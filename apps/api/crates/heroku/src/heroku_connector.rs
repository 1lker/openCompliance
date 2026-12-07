//! Heroku read-only connector (IAN-396): Platform API v3 integration constrained strictly to
//! `identity` and `read` OAuth scopes, its 28 compliance rules, database store, scheduled
//! collector, and operator routes.

pub mod client;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use ring::aead::LessSafeKey;
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use url::Url;

use self::{
    client::{AccessToken, Heroku, SourceError, Team},
    rules::{Inputs, Parameters, Receipt},
    store::{Claim, Failure, NewRun, Plan, StoredConnection, TestResult, Trigger},
};
use crate::{
    access,
    config::setting,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as contract_store,
    },
    connector_inventory::{self, CollectionState},
    hr_roster,
    server_secret::{self, EncryptionSecret, Purpose},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_HEROKU_WORKSPACE";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE";
const ENCRYPTION_SECRET_LABEL: &str = "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE";
const SETTINGS: [&str; 2] = [WORKSPACE, TOKEN_FILE];

/// Activity event kinds allowed by `access_events_kind_check` in `0157_platform_connectors_b.sql`.
pub(crate) const EVENT_CONNECTED: &str = "heroku_connected";
pub(crate) const EVENT_DISCONNECTED: &str = "heroku_disconnected";
pub(crate) const EVENT_COLLECTED: &str = "heroku_collected";
pub(crate) const EVENT_SCHEDULE_CONFIGURED: &str = "heroku_schedule_configured";

/// Derived AES-256-GCM key protecting Heroku OAuth tokens at rest. Its bytes never print.
pub struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn token_aad(workspace: &str, target_id: &str) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(target_id.as_bytes());
    aad
}

impl TokenSeal {
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::HerokuToken))
    }

    pub fn seal(&self, workspace: &str, target_id: &str, token: &AccessToken) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &token_aad(workspace, target_id), token.sealable()).ok()
    }

    pub fn open(&self, workspace: &str, target_id: &str, sealed: &[u8]) -> Option<AccessToken> {
        server_secret::open(
            &self.0,
            &token_aad(workspace, target_id),
            sealed,
            AccessToken::from_opened,
        )
    }
}

/// Deployment configuration of the Heroku connector for one private workspace.
pub struct Config {
    workspace: String,
    token_file: Option<PathBuf>,
    seal: TokenSeal,
    heroku: Heroku,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("has_token_file", &self.token_file.is_some())
            .finish_non_exhaustive()
    }
}

fn invalid_config(reason: &str) -> io::Error {
    io::Error::other(format!("Invalid Heroku connector configuration: {reason}"))
}

impl Config {
    /// Reads deployment settings at startup. Returns `Ok(None)` when no Heroku setting is present.
    /// Refuses public demo mode, missing shared OIDC sign-in, or missing encryption secret.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(policy, shared_oidc, &setting, server_secret::configure)
    }

    pub fn load_with(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        lookup: crate::config::Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| lookup(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(invalid_config(
                "the public demo cannot hold Heroku credentials",
            ));
        }
        if !shared_oidc {
            return Err(invalid_config("shared OIDC sign-in is required"));
        }
        let Some(workspace) = lookup(WORKSPACE) else {
            return Err(invalid_config("set OPEN_COMPLIANCE_HEROKU_WORKSPACE"));
        };
        if !crate::valid_id(&workspace) || workspace == access::DEMO_WORKSPACE {
            return Err(invalid_config(
                "OPEN_COMPLIANCE_HEROKU_WORKSPACE is not a private workspace",
            ));
        }
        let token_file = match lookup(TOKEN_FILE) {
            None => None,
            Some(path) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(invalid_config(
                        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE must not be empty",
                    ));
                }
                Some(PathBuf::from(trimmed))
            }
        };
        let Some(encryption_secret) = secret()? else {
            return Err(invalid_config(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal Heroku tokens",
            ));
        };
        let heroku = Heroku::production().map_err(|_| invalid_config("no HTTPS client"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            token_file,
            seal: TokenSeal::new(&encryption_secret),
            heroku,
        })))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn secret_reference_label(&self) -> String {
        self.token_file.as_ref().map_or_else(
            || ENCRYPTION_SECRET_LABEL.to_owned(),
            |path| path.display().to_string(),
        )
    }

    pub fn has_token_file(&self) -> bool {
        self.token_file.is_some()
    }

    pub(crate) fn token_file_path(&self) -> Option<&PathBuf> {
        self.token_file.as_ref()
    }

    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    pub(crate) fn heroku(&self) -> &Heroku {
        &self.heroku
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[7; 32])),
            heroku: Heroku::new(origin).unwrap(),
        })
    }
}

/// Deadline for one collection run: bounded by the schedule lease.
pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Output of one read-only collection run before writing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub inferred_plan: Option<Plan>,
    pub refreshed_target_name: Option<String>,
    pub receipt: Receipt,
    pub results: Vec<CheckResult>,
    pub failure: Option<Failure>,
    pub health: HealthChange,
    pub complete: bool,
}

fn non_plan_errors(inputs: &Inputs) -> Vec<SourceError> {
    let mut errors = Vec::new();
    let mut push = |err: Option<SourceError>| {
        if let Some(err) = err
            && err != SourceError::PlanNotIncluded
        {
            errors.push(err);
        }
    };
    push(inputs.account_error);
    push(inputs.enterprise_accounts_error);
    push(inputs.teams_error);
    push(inputs.apps_error);
    push(inputs.spaces_error);
    push(inputs.stacks_error);
    push(inputs.oauth_authorizations_error);
    push(inputs.ssh_keys_error);
    for map in [
        &inputs.enterprise_members_errors,
        &inputs.enterprise_archives_errors,
        &inputs.enterprise_events_errors,
        &inputs.team_members_errors,
        &inputs.team_preferences_errors,
        &inputs.team_invitations_errors,
        &inputs.team_identity_providers_errors,
        &inputs.team_apps_errors,
        &inputs.team_addons_errors,
        &inputs.team_allowed_addon_services_errors,
        &inputs.app_collaborators_errors,
        &inputs.app_addons_errors,
        &inputs.app_domains_errors,
        &inputs.app_sni_endpoints_errors,
        &inputs.app_features_errors,
        &inputs.app_log_drains_errors,
        &inputs.app_telemetry_drains_errors,
        &inputs.space_inbound_rulesets_errors,
        &inputs.space_telemetry_drains_errors,
    ] {
        for &err in map.values() {
            push(Some(err));
        }
    }
    errors
}

fn compute_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            Failure::TokenUnreadable | Failure::TokenRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::NoScope => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::MissingPermission),
            },
            Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    let errors = non_plan_errors(inputs);
    if errors.contains(&SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&SourceError::RateLimited) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        };
    }
    if errors.contains(&SourceError::PaginationGap) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::PaginationGap),
        };
    }
    if errors
        .iter()
        .any(|err| matches!(err, SourceError::Unavailable | SourceError::InvalidResponse))
    {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    if errors.contains(&SourceError::PermissionDenied) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Probes plan tier from live Heroku endpoints (best effort; non-fatal errors fall back cleanly).
pub(crate) async fn infer_plan(heroku: &Heroku, token: &AccessToken, deadline: Instant) -> Plan {
    let enterprises = heroku.enterprise_accounts(token, deadline).await;
    if !enterprises.items.is_empty() {
        return Plan::Enterprise;
    }
    let teams = heroku.teams(token, deadline).await;
    if !teams.items.is_empty() {
        return Plan::Teams;
    }
    if (enterprises.error.is_none() || enterprises.error == Some(SourceError::PlanNotIncluded))
        && (teams.error.is_none() || teams.error == Some(SourceError::PlanNotIncluded))
    {
        return Plan::Personal;
    }
    Plan::Unknown
}

/// Collects all read-only Heroku Platform API v3 evidence for a stored connection without holding
/// any database transaction.
pub async fn collect_for_stored(
    config: &Config,
    workspace: &str,
    stored: &StoredConnection,
    hr_roster: Option<hr_roster::Recorded>,
    deadline: Instant,
) -> Collected {
    let token = config
        .seal
        .open(workspace, &stored.target_id, &stored.sealed_token);
    collect_with_token(
        config.heroku(),
        &stored.target_id,
        &stored.target_name,
        stored.config_json.0.clone(),
        hr_roster,
        token.as_ref(),
        deadline,
    )
    .await
}

/// Pure network collection helper taking an opened `Option<&AccessToken>` (testable directly without
/// PostgreSQL).
pub async fn collect_with_token(
    heroku: &Heroku,
    target_id: &str,
    target_name: &str,
    parameters: Parameters,
    hr_roster: Option<hr_roster::Recorded>,
    token: Option<&AccessToken>,
    deadline: Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs::empty(started_at);
    inputs.target_id = target_id.to_owned();
    inputs.target_name = target_name.to_owned();
    inputs.parameters = parameters.normalized();
    if let Some(recorded) = hr_roster {
        inputs.hr_roster = Some(recorded.roster);
        inputs.hr_roster_provider = Some(recorded.provider);
    }

    let Some(token) = token else {
        inputs.account_error = Some(SourceError::Authentication);
        inputs.teams_error = Some(SourceError::Authentication);
        inputs.apps_error = Some(SourceError::Authentication);
        inputs.spaces_error = Some(SourceError::Authentication);
        inputs.stacks_error = Some(SourceError::Authentication);
        inputs.enterprise_accounts_error = Some(SourceError::Authentication);
        inputs.oauth_authorizations_error = Some(SourceError::Authentication);
        inputs.ssh_keys_error = Some(SourceError::Authentication);
        inputs.observed_at = Utc::now();
        return finalize_collection(
            inputs,
            started_at,
            None,
            None,
            Some(Failure::TokenUnreadable),
        );
    };

    let account = match heroku.account(token, deadline).await {
        Ok(account) => {
            let display = account
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or(&account.email)
                .to_owned();
            inputs.target_name = display.clone();
            inputs.account = Some(account);
            Some(display)
        }
        Err(err) => {
            inputs.account_error = Some(err);
            if matches!(
                err,
                SourceError::Authentication
                    | SourceError::PermissionDenied
                    | SourceError::Unavailable
            ) {
                let failure = match err {
                    SourceError::Authentication => Failure::TokenRefused,
                    SourceError::PermissionDenied => Failure::NoScope,
                    _ => Failure::Unavailable,
                };
                inputs.teams_error = Some(err);
                inputs.apps_error = Some(err);
                inputs.spaces_error = Some(err);
                inputs.stacks_error = Some(err);
                inputs.enterprise_accounts_error = Some(err);
                inputs.oauth_authorizations_error = Some(err);
                inputs.ssh_keys_error = Some(err);
                inputs.observed_at = Utc::now();
                return finalize_collection(inputs, started_at, None, None, Some(failure));
            }
            None
        }
    };

    // Enterprise Accounts + members, teams discovery, Audit Trail archives & events.
    let mut team_map: BTreeMap<String, Team> = BTreeMap::new();
    let ent_listing = heroku.enterprise_accounts(token, deadline).await;
    inputs.enterprise_accounts_error = ent_listing.error;
    for mut ent in ent_listing.items {
        if let Ok(detail) = heroku
            .enterprise_account_detail(&ent.id, token, deadline)
            .await
        {
            ent = detail;
        }
        let members = heroku
            .enterprise_account_members(&ent.id, token, deadline)
            .await;
        if let Some(err) = members.error {
            inputs.enterprise_members_errors.insert(ent.id.clone(), err);
        }
        inputs
            .enterprise_members
            .insert(ent.id.clone(), members.items);

        let can_manage = ent.permissions.is_empty()
            || ent
                .permissions
                .iter()
                .any(|perm| perm.eq_ignore_ascii_case("manage"));
        if can_manage {
            let ent_teams = heroku
                .enterprise_account_teams(&ent.id, token, deadline)
                .await;
            for team in ent_teams.items {
                team_map.insert(team.id.clone(), team);
            }
            let archives = heroku
                .enterprise_account_archives(&ent.id, token, deadline)
                .await;
            if let Some(err) = archives.error {
                inputs
                    .enterprise_archives_errors
                    .insert(ent.id.clone(), err);
            }
            inputs
                .enterprise_archives
                .insert(ent.id.clone(), archives.items);

            let today = Utc::now().date_naive();
            match heroku
                .enterprise_account_events_day(&ent.id, today, token, deadline)
                .await
            {
                Ok(day_summary) => {
                    inputs.enterprise_events.insert(ent.id.clone(), day_summary);
                }
                Err(err) => {
                    inputs.enterprise_events_errors.insert(ent.id.clone(), err);
                }
            }
        }
        inputs.enterprise_accounts.push(ent);
    }

    // Teams + members, preferences, invitations, identity providers, team apps, add-ons.
    let teams_listing = heroku.teams(token, deadline).await;
    inputs.teams_error = teams_listing.error;
    for team in teams_listing.items {
        team_map.insert(team.id.clone(), team);
    }
    let mut teams = Vec::with_capacity(team_map.len());
    for mut team in team_map.into_values() {
        if team.identity_provider.is_none()
            && let Ok(detail) = heroku.team_detail(&team.name, token, deadline).await
        {
            team.identity_provider = detail.identity_provider;
        }
        let members = heroku.team_members(&team.name, token, deadline).await;
        if let Some(err) = members.error {
            inputs.team_members_errors.insert(team.id.clone(), err);
        }
        inputs.team_members.insert(team.id.clone(), members.items);

        match heroku.team_preferences(&team.name, token, deadline).await {
            Ok(prefs) => {
                inputs.team_preferences.insert(team.id.clone(), prefs);
            }
            Err(err) => {
                inputs.team_preferences_errors.insert(team.id.clone(), err);
            }
        }

        let invitations = heroku.team_invitations(&team.name, token, deadline).await;
        if let Some(err) = invitations.error {
            inputs.team_invitations_errors.insert(team.id.clone(), err);
        }
        inputs
            .team_invitations
            .insert(team.id.clone(), invitations.items);

        let idps = heroku
            .team_identity_providers(&team.name, token, deadline)
            .await;
        if let Some(err) = idps.error {
            inputs
                .team_identity_providers_errors
                .insert(team.id.clone(), err);
        }
        inputs
            .team_identity_providers
            .insert(team.id.clone(), idps.items);

        let team_apps = heroku.team_apps(&team, token, deadline).await;
        if let Some(err) = team_apps.error {
            inputs.team_apps_errors.insert(team.id.clone(), err);
        }
        inputs.team_apps.insert(team.id.clone(), team_apps.items);

        let team_addons = heroku.team_addons(&team.name, token, deadline).await;
        if let Some(err) = team_addons.error {
            inputs.team_addons_errors.insert(team.id.clone(), err);
        }
        inputs
            .team_addons
            .insert(team.id.clone(), team_addons.items);

        let allowed_addons = heroku
            .team_allowed_addon_services(&team.name, token, deadline)
            .await;
        if let Some(err) = allowed_addons.error {
            inputs
                .team_allowed_addon_services_errors
                .insert(team.id.clone(), err);
        }
        inputs
            .team_allowed_addon_services
            .insert(team.id.clone(), allowed_addons.items);

        teams.push(team);
    }
    inputs.teams = teams;

    // Spaces + inbound rulesets + Fir space telemetry drains.
    let spaces_listing = heroku.spaces(token, deadline).await;
    inputs.spaces_error = spaces_listing.error;
    for space in spaces_listing.items {
        match heroku
            .space_inbound_ruleset(&space.id, token, deadline)
            .await
        {
            Ok(ruleset) => {
                inputs
                    .space_inbound_rulesets
                    .insert(space.id.clone(), ruleset);
            }
            Err(err) => {
                inputs
                    .space_inbound_rulesets_errors
                    .insert(space.id.clone(), err);
            }
        }
        if space
            .generation
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case("fir"))
        {
            let drains = heroku
                .space_telemetry_drains(&space.id, token, deadline)
                .await;
            if let Some(err) = drains.error {
                inputs
                    .space_telemetry_drains_errors
                    .insert(space.id.clone(), err);
            }
            inputs
                .space_telemetry_drains
                .insert(space.id.clone(), drains.items);
        }
        inputs.spaces.push(space);
    }

    // Stacks catalog.
    let stacks_listing = heroku.stacks(token, deadline).await;
    inputs.stacks_error = stacks_listing.error;
    inputs.stacks = stacks_listing.items;

    // Apps + collaborators, add-ons, domains, SNI endpoints, features, log/telemetry drains.
    let apps_listing = heroku.apps(token, deadline).await;
    inputs.apps_error = apps_listing.error;
    inputs.apps = apps_listing.items;
    let active_apps: Vec<_> = inputs
        .apps
        .iter()
        .filter(|app| app.archived_at.is_none())
        .cloned()
        .collect();
    for app in &active_apps {
        let collabs = if app.team_id.is_some() || app.team_name.is_some() {
            heroku
                .team_app_collaborators(&app.id, token, deadline)
                .await
        } else {
            heroku.app_collaborators(&app.id, token, deadline).await
        };
        if let Some(err) = collabs.error {
            inputs.app_collaborators_errors.insert(app.id.clone(), err);
        }
        inputs
            .app_collaborators
            .insert(app.id.clone(), collabs.items);

        let addons = heroku.app_addons(&app.id, token, deadline).await;
        if let Some(err) = addons.error {
            inputs.app_addons_errors.insert(app.id.clone(), err);
        }
        inputs.app_addons.insert(app.id.clone(), addons.items);

        let domains = heroku.app_domains(&app.id, token, deadline).await;
        if let Some(err) = domains.error {
            inputs.app_domains_errors.insert(app.id.clone(), err);
        }
        inputs.app_domains.insert(app.id.clone(), domains.items);

        let sni = heroku.app_sni_endpoints(&app.id, token, deadline).await;
        if let Some(err) = sni.error {
            inputs.app_sni_endpoints_errors.insert(app.id.clone(), err);
        }
        inputs.app_sni_endpoints.insert(app.id.clone(), sni.items);

        let is_fir_app = app
            .generation
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case("fir"));
        if app.space.is_some() && !is_fir_app {
            let features = heroku.app_features(&app.id, token, deadline).await;
            if let Some(err) = features.error {
                inputs.app_features_errors.insert(app.id.clone(), err);
            }
            inputs.app_features.insert(app.id.clone(), features.items);
        }

        if is_fir_app {
            let drains = heroku.app_telemetry_drains(&app.id, token, deadline).await;
            if let Some(err) = drains.error {
                inputs
                    .app_telemetry_drains_errors
                    .insert(app.id.clone(), err);
            }
            inputs
                .app_telemetry_drains
                .insert(app.id.clone(), drains.items);
        } else {
            let drains = heroku.app_log_drains(&app.id, token, deadline).await;
            if let Some(err) = drains.error {
                inputs.app_log_drains_errors.insert(app.id.clone(), err);
            }
            inputs.app_log_drains.insert(app.id.clone(), drains.items);
        }
    }

    // Calling account's own OAuth authorizations and SSH keys.
    let auths = heroku.oauth_authorizations(token, deadline).await;
    inputs.oauth_authorizations_error = auths.error;
    inputs.oauth_authorizations = auths.items;

    let keys = heroku.account_keys(token, deadline).await;
    inputs.ssh_keys_error = keys.error;
    inputs.ssh_keys = keys.items;

    let inferred_plan = if !inputs.enterprise_accounts.is_empty() {
        Some(Plan::Enterprise)
    } else if !inputs.teams.is_empty() {
        Some(Plan::Teams)
    } else if inputs.account.is_some() {
        Some(Plan::Personal)
    } else {
        None
    };

    inputs.observed_at = Utc::now();
    finalize_collection(inputs, started_at, inferred_plan, account, None)
}

fn finalize_collection(
    inputs: Inputs,
    started_at: DateTime<Utc>,
    inferred_plan: Option<Plan>,
    refreshed_target_name: Option<String>,
    failure: Option<Failure>,
) -> Collected {
    let finished_at = inputs.observed_at.max(started_at);
    let results = rules::evaluate_all(&inputs, started_at, finished_at);
    let health = compute_health(&inputs, failure);
    let complete = failure.is_none()
        && non_plan_errors(&inputs).is_empty()
        && results.iter().all(|res| {
            res.collection().coverage.state() == CoverageState::Complete
                || res.collection().coverage.reasons().iter().all(|r| {
                    matches!(
                        r,
                        CoverageReason::OutOfLicence | CoverageReason::UnconfirmedRoster
                    )
                })
        });
    let receipt = Receipt::new(inputs);
    Collected {
        started_at,
        finished_at,
        inferred_plan,
        refreshed_target_name,
        receipt,
        results,
        failure,
        health,
        complete,
    }
}

/// Errors while storing a collected Heroku run.
#[derive(Debug)]
pub(crate) enum StoreRunError {
    Disconnected,
    Superseded,
    NotConnected,
    Database,
}

impl From<sqlx::Error> for StoreRunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

impl From<contract_store::StoreError> for StoreRunError {
    fn from(_: contract_store::StoreError) -> Self {
        Self::Database
    }
}

/// Persists all 28 contract check results, connection health, and the `heroku_runs` row inside
/// the caller's open transaction.
pub(crate) async fn persist_run(
    connection: &mut PgConnection,
    workspace: &str,
    stored: &StoredConnection,
    claim: &Claim,
    trigger: Trigger,
    requested_by: Option<&str>,
    collected: &Collected,
) -> Result<(), StoreRunError> {
    if connector_inventory::disconnected_held(connection, workspace, Provider::Heroku).await? {
        return Err(StoreRunError::Disconnected);
    }
    if !store::lock_claim(connection, claim).await? {
        return Err(StoreRunError::Superseded);
    }
    if !store::still_connected(connection, workspace, stored.claim_fence).await? {
        return Err(StoreRunError::NotConnected);
    }
    if let Some(name) = &collected.refreshed_target_name {
        let plan = collected
            .inferred_plan
            .unwrap_or_else(|| Plan::parse(&stored.plan));
        store::refresh_identity(connection, workspace, name, plan).await?;
    }

    let mut checks = Vec::with_capacity(collected.results.len());
    for result in &collected.results {
        let check_id = contract_store::record(connection, workspace, result).await?;
        checks.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: result.outcome().into(),
            description: result.description().to_owned(),
        });
    }

    health::record_change(connection, workspace, Provider::Heroku, collected.health).await?;
    store::record_run(
        connection,
        NewRun {
            workspace_id: workspace,
            target_id: &stored.target_id,
            trigger,
            requested_by,
            started_at: collected.started_at,
            finished_at: collected.finished_at,
            complete: collected.complete,
            failure: collected.failure,
            checks: &checks,
            receipt: &collected.receipt,
        },
    )
    .await?;

    if let Some(member_id) = requested_by {
        let first_check_id = checks.first().map(|item| item.check_id.as_str());
        access::event(
            connection,
            workspace,
            member_id,
            EVENT_COLLECTED,
            first_check_id,
        )
        .await?;
    }

    store::release(connection, claim).await?;
    Ok(())
}

/// Runs one scheduled collection cycle if a claim was taken. Always releases the lease.
async fn run_scheduled_claim(pool: &PgPool, config: &Config, claim: &Claim, deadline: Instant) {
    let workspace = config.workspace();
    let result: Result<(), StoreRunError> = async {
        let (stored, hr_roster) = {
            let mut connection = pool.acquire().await?;
            if connector_inventory::collection_state(
                &mut connection,
                workspace,
                Provider::Heroku,
                true,
            )
            .await?
                == CollectionState::Disconnected
            {
                return Err(StoreRunError::Disconnected);
            }
            let Some(stored) = store::read_connection(&mut connection, workspace, false).await?
            else {
                return Err(StoreRunError::NotConnected);
            };
            let hr_roster = hr_roster::latest(&mut connection, workspace).await?;
            (stored, hr_roster)
        };

        let collected = collect_for_stored(config, workspace, &stored, hr_roster, deadline).await;

        let mut tx = pool.begin().await?;
        persist_run(
            &mut tx,
            workspace,
            &stored,
            claim,
            Trigger::Scheduled,
            None,
            &collected,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;

    if let Err(err) = result {
        if let Ok(mut conn) = pool.acquire().await {
            let _ = store::release(&mut conn, claim).await;
        }
        match err {
            StoreRunError::Disconnected | StoreRunError::NotConnected => {}
            StoreRunError::Superseded => {
                tracing::warn!("Scheduled Heroku run outlived its lease and recorded nothing");
            }
            StoreRunError::Database => {
                tracing::error!("Scheduled Heroku run could not be recorded");
            }
        }
    }
}

/// Background polling loop executing scheduled Heroku runs whenever due.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let run_deadline = deadline();
        match store::claim_due(&pool, config.workspace()).await {
            Ok(Some(claim)) => {
                run_scheduled_claim(&pool, &config, &claim, run_deadline).await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("Heroku schedule could not be read"),
        }
    }
}
