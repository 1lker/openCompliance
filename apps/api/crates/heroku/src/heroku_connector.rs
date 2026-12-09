//! Heroku read-only connector: Platform API v3 integration constrained strictly to `identity` and
//! `read` OAuth scopes, its 28 compliance rules, database store, scheduled collector, and operator
//! routes.

pub(crate) mod client;
pub mod routes;
pub mod rules;
pub(crate) mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use ring::aead::LessSafeKey;
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
#[cfg(any(test, feature = "test-support"))]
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
        CheckResult, CoverageReason, CoverageState, LiveProbeOutcome, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as contract_store,
    },
    connector_inventory::{
        self, CollectionState, SecretReference,
        secret_reference::{ReferenceError, read_path, read_path_blocking},
    },
    hr_roster,
    server_secret::{self, EncryptionSecret, Purpose},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_HEROKU_WORKSPACE";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE";
const SETTINGS: [&str; 2] = [WORKSPACE, TOKEN_FILE];

/// Activity event kinds allowed by `access_events_kind_check` in `0160_platform_connectors_b.sql`.
pub(crate) const EVENT_CONNECTED: &str = "heroku_connected";
pub(crate) const EVENT_DISCONNECTED: &str = "heroku_disconnected";
pub(crate) const EVENT_COLLECTED: &str = "heroku_collected";
pub(crate) const EVENT_SCHEDULE_CONFIGURED: &str = "heroku_schedule_configured";

/// Derived AES-256-GCM key protecting Heroku OAuth tokens at rest. Its bytes never print.
pub(crate) struct TokenSeal(LessSafeKey);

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
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::HerokuToken))
    }

    pub(crate) fn seal(
        &self,
        workspace: &str,
        target_id: &str,
        token: &AccessToken,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &token_aad(workspace, target_id), token.sealable()).ok()
    }

    pub(crate) fn open(
        &self,
        workspace: &str,
        target_id: &str,
        sealed: &[u8],
    ) -> Option<AccessToken> {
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
    token_file: PathBuf,
    seal: TokenSeal,
    heroku: Heroku,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}

fn invalid_setting(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{key} {problem}"))
}

impl Config {
    /// Reads deployment settings at startup. Returns `Ok(None)` when no Heroku setting is present.
    /// Refuses public demo mode, missing shared OIDC sign-in, missing or non-regular token file,
    /// or missing encryption secret.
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
            return Err(io::Error::other(
                "the Heroku connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Heroku connector",
            ));
        }
        let workspace = lookup(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let token_file = lookup(TOKEN_FILE)
            .map(|path| path.trim().to_owned())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(TOKEN_FILE, "must name the OAuth token file on the server")
            })?;
        let raw_token = read_path_blocking(&token_file).map_err(|err| match err {
            ReferenceError::Unreadable => invalid_setting(TOKEN_FILE, "could not be read"),
            ReferenceError::Refused => {
                invalid_setting(TOKEN_FILE, "must name a regular file within the size limit")
            }
        })?;
        if AccessToken::parse_and_wipe(raw_token).is_none() {
            return Err(invalid_setting(
                TOKEN_FILE,
                "does not hold a valid credential",
            ));
        }
        let Some(encryption_secret) = secret()? else {
            return Err(invalid_setting(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                "is required to seal Heroku tokens",
            ));
        };
        let heroku =
            Heroku::production().map_err(|_| io::Error::other("no HTTPS client for Heroku"))?;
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

    /// Operator-managed server file holding the Heroku OAuth Bearer token.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.token_file.display().to_string())
    }

    /// Lightweight read-only readiness probe re-reading `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE` and
    /// verifying credentials against `GET /account` (`identity` scope) and `GET /apps` with
    /// `Range: id ..; max=1;` (`read` scope).
    pub async fn probe_live(&self) -> LiveProbeOutcome {
        let Ok(raw) = read_path(&self.token_file).await else {
            return LiveProbeOutcome::CredentialUnreadable;
        };
        let Some(token) = AccessToken::parse_and_wipe(raw) else {
            return LiveProbeOutcome::CredentialUnreadable;
        };
        let probe_deadline = Instant::now() + client::REQUEST_TIMEOUT;
        if let Err(err) = self.heroku.account(&token, probe_deadline).await {
            return match err {
                SourceError::Authentication | SourceError::PermissionDenied => {
                    LiveProbeOutcome::CredentialRefused
                }
                _ => LiveProbeOutcome::Unreachable,
            };
        }
        match self.heroku.verify_read_scope(&token, probe_deadline).await {
            Ok(()) => LiveProbeOutcome::Verified,
            Err(SourceError::Authentication | SourceError::PermissionDenied) => {
                LiveProbeOutcome::CredentialRefused
            }
            Err(_) => LiveProbeOutcome::Unreachable,
        }
    }

    pub(crate) fn token_file_path(&self) -> &Path {
        &self.token_file
    }

    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    pub(crate) fn heroku(&self) -> &Heroku {
        &self.heroku
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[7; 32])),
            heroku: Heroku::new(origin).unwrap(),
        })
    }
}

/// Deadline for one collection run: bounded by the schedule lease.
pub(crate) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Output of one read-only collection run before writing to PostgreSQL.
pub(crate) struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) inferred_plan: Option<Plan>,
    pub(crate) refreshed_target_name: Option<String>,
    pub(crate) receipt: Receipt,
    pub(crate) results: Vec<CheckResult>,
    pub(crate) failure: Option<Failure>,
    pub(crate) health: HealthChange,
    pub(crate) complete: bool,
}

/// Errors that indicate degraded collection health or an incomplete run.
///
/// Plan gates (`PlanNotIncluded`) are always exempt. Under the documented minimal strictly
/// read-only preset (Team `viewer` + Enterprise `view` with OAuth scopes `identity` and `read`),
/// HTTP 403 (`PermissionDenied`) on elevated-role endpoints is expected and recorded per-check on
/// `connector_check_records.coverage` without degrading overall connection health or failing
/// `heroku_runs.complete`.
fn unexpected_run_errors(inputs: &Inputs) -> Vec<SourceError> {
    fn push_core(errors: &mut Vec<SourceError>, err: Option<SourceError>) {
        if let Some(err) = err
            && err != SourceError::PlanNotIncluded
        {
            errors.push(err);
        }
    }
    fn push_optional(errors: &mut Vec<SourceError>, err: Option<SourceError>) {
        if let Some(err) = err
            && !matches!(
                err,
                SourceError::PlanNotIncluded | SourceError::PermissionDenied
            )
        {
            errors.push(err);
        }
    }

    let mut errors = Vec::new();

    // Core endpoints expected under minimal Team `viewer` + Enterprise `view` + `identity`/`read`.
    push_core(&mut errors, inputs.account_error);
    push_core(&mut errors, inputs.enterprise_accounts_error);
    push_core(&mut errors, inputs.teams_error);
    push_core(&mut errors, inputs.apps_error);
    push_core(&mut errors, inputs.spaces_error);
    push_core(&mut errors, inputs.stacks_error);
    for map in [
        &inputs.enterprise_members_errors,
        &inputs.team_members_errors,
        &inputs.team_preferences_errors,
        &inputs.team_invitations_errors,
        &inputs.team_apps_errors,
        &inputs.app_collaborators_errors,
        &inputs.app_domains_errors,
        &inputs.app_features_errors,
    ] {
        for &err in map.values() {
            push_core(&mut errors, Some(err));
        }
    }

    // Elevated-role or calling-account endpoints whose 403 is documented under the minimal preset.
    push_optional(&mut errors, inputs.oauth_authorizations_error);
    push_optional(&mut errors, inputs.ssh_keys_error);
    for map in [
        &inputs.enterprise_teams_errors,
        &inputs.enterprise_archives_errors,
        &inputs.enterprise_events_errors,
        &inputs.team_identity_providers_errors,
        &inputs.team_addons_errors,
        &inputs.team_allowed_addon_services_errors,
        &inputs.app_addons_errors,
        &inputs.app_sni_endpoints_errors,
        &inputs.app_log_drains_errors,
        &inputs.app_telemetry_drains_errors,
        &inputs.space_inbound_rulesets_errors,
        &inputs.space_telemetry_drains_errors,
    ] {
        for &err in map.values() {
            push_optional(&mut errors, Some(err));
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
    let errors = unexpected_run_errors(inputs);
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
///
/// Requires `GET /enterprise-accounts` to succeed or return `PlanNotIncluded` (`ent_clean`) before
/// inferring `Plan::Teams` or `Plan::Personal`, so transient errors never downgrade an established
/// `Enterprise` plan.
pub(crate) async fn infer_plan(heroku: &Heroku, token: &AccessToken, deadline: Instant) -> Plan {
    let enterprises = heroku.enterprise_accounts(token, deadline).await;
    if !enterprises.items.is_empty() {
        return Plan::Enterprise;
    }
    let ent_clean =
        enterprises.error.is_none() || enterprises.error == Some(SourceError::PlanNotIncluded);
    if !ent_clean {
        return Plan::Unknown;
    }
    let teams = heroku.teams(token, deadline).await;
    if !teams.items.is_empty() {
        return Plan::Teams;
    }
    let teams_clean = teams.error.is_none() || teams.error == Some(SourceError::PlanNotIncluded);
    if teams_clean {
        return Plan::Personal;
    }
    Plan::Unknown
}

/// Collects all read-only Heroku Platform API v3 evidence for a stored connection without holding
/// any database transaction.
pub(crate) async fn collect_for_stored(
    config: &Config,
    workspace: &str,
    stored: &StoredConnection,
    hr_roster: hr_roster::Latest,
    deadline: Instant,
) -> Collected {
    let token = config
        .seal
        .open(workspace, &stored.target_id, &stored.sealed_token);
    collect_with_token_latest(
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
#[cfg(test)]
pub(crate) async fn collect_with_token(
    heroku: &Heroku,
    target_id: &str,
    target_name: &str,
    parameters: Parameters,
    hr_roster: Option<hr_roster::Recorded>,
    token: Option<&AccessToken>,
    deadline: Instant,
) -> Collected {
    let latest = match hr_roster {
        Some(recorded) => hr_roster::Latest::One(recorded),
        None => hr_roster::Latest::None,
    };
    collect_with_token_latest(
        heroku,
        target_id,
        target_name,
        parameters,
        latest,
        token,
        deadline,
    )
    .await
}

async fn collect_with_token_latest(
    heroku: &Heroku,
    target_id: &str,
    target_name: &str,
    parameters: Parameters,
    hr_roster: hr_roster::Latest,
    token: Option<&AccessToken>,
    deadline: Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs::empty(started_at);
    inputs.target_id = target_id.to_owned();
    inputs.target_name = target_name.to_owned();
    inputs.parameters = parameters.normalized();
    let (single_roster, conflicts) = hr_roster.into_parts();
    if let Some(recorded) = single_roster {
        inputs.hr_roster = Some(recorded.roster);
        inputs.hr_roster_provider = Some(recorded.provider);
    }
    inputs.hr_roster_conflicts = conflicts;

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
            if let Some(err) = ent_teams.error {
                inputs.enterprise_teams_errors.insert(ent.id.clone(), err);
            }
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
    // Collect per-app endpoints across the deduplicated union of active `apps` and `team_apps`
    // using space-enriched `generation` before distinguishing Fir vs Cedar drains/features.
    let active_apps = rules::active_apps_enriched(&inputs);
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

    // Require `ent_clean` before inferring `Plan::Teams` or `Plan::Personal`, and `teams_clean`
    // before inferring `Plan::Personal`, avoiding downgrading an established plan on transient
    // errors.
    let ent_clean = inputs.enterprise_accounts_error.is_none()
        || inputs.enterprise_accounts_error == Some(SourceError::PlanNotIncluded);
    let teams_clean =
        inputs.teams_error.is_none() || inputs.teams_error == Some(SourceError::PlanNotIncluded);
    let inferred_plan = if !inputs.enterprise_accounts.is_empty() {
        Some(Plan::Enterprise)
    } else if ent_clean && !inputs.teams.is_empty() {
        Some(Plan::Teams)
    } else if inputs.account.is_some() && ent_clean && teams_clean {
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
    let unexpected = unexpected_run_errors(&inputs);
    let complete = failure.is_none()
        && unexpected.is_empty()
        && results.iter().all(|res| {
            let coverage = &res.collection().coverage;
            if coverage.state() == CoverageState::Complete {
                return true;
            }
            // Absent or incomplete external HR roster is outside Heroku collection itself.
            if res.collection().rule.id == rules::LEAVERS_REMOVED.id
                && inputs
                    .hr_roster
                    .as_ref()
                    .is_none_or(|roster| !roster.complete)
            {
                return true;
            }
            coverage.reasons().iter().all(|reason| {
                matches!(
                    reason,
                    CoverageReason::OutOfLicence
                        | CoverageReason::UnconfirmedRoster
                        | CoverageReason::SettingNotSet
                        | CoverageReason::MissingPermission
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
    ConnectionChanged,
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
    // Enforce canonical lock order across all Heroku write transactions:
    // `connector_inventory` -> `heroku_connections` -> `heroku_check_schedules`.
    if connector_inventory::disconnected_held(connection, workspace, Provider::Heroku).await? {
        return Err(StoreRunError::Disconnected);
    }
    match store::lock_connection_fence(connection, workspace).await? {
        None => return Err(StoreRunError::NotConnected),
        Some(fence) if fence != stored.claim_fence => {
            return Err(StoreRunError::ConnectionChanged);
        }
        Some(_) => {}
    }
    if !store::lock_claim(connection, claim).await? {
        return Err(StoreRunError::Superseded);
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

/// Disconnects Heroku inside the caller's open transaction: deletes the sealed token, disables
/// the schedule, marks the connector inventory disconnected, records `NotConfigured` health, and
/// emits `heroku_disconnected` once when state changed. Shared by both connector disconnect and
/// inventory disconnect.
pub async fn disconnect_from_inventory(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    // Lock `connector_inventory` before `heroku_connections` and `heroku_check_schedules`
    // whenever an inventory row exists so all writers share one canonical lock order. When
    // neither a connection nor an inventory row exists, skip inserting a synthetic inventory row.
    let existing_inventory =
        connector_inventory::store::read(&mut *connection, workspace, Provider::Heroku).await?;
    let mut locked_inventory = if let Some(existing) = existing_inventory {
        Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::Heroku,
                &existing.resources,
                member_id,
            )
            .await?,
        )
    } else {
        None
    };

    let stored = store::read_connection(&mut *connection, workspace, true).await?;

    if locked_inventory.is_none()
        && let Some(row) = &stored
    {
        locked_inventory = Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::Heroku,
                std::slice::from_ref(&row.target_id),
                member_id,
            )
            .await?,
        );
    }

    let mut was_connected = false;
    if let Some(inventory) = locked_inventory {
        if let Some(row) = &stored {
            connector_inventory::store::set_resources(
                &mut *connection,
                workspace,
                Provider::Heroku,
                std::slice::from_ref(&row.target_id),
                member_id,
            )
            .await?;
        }
        was_connected = inventory.disconnected_at.is_none();
        if was_connected {
            connector_inventory::store::set_connected(
                &mut *connection,
                workspace,
                Provider::Heroku,
                false,
                member_id,
            )
            .await?;
        }
    }

    let deleted = store::delete_connection(&mut *connection, workspace).await?;
    store::disable_schedule(&mut *connection, workspace).await?;

    health::record_change(
        &mut *connection,
        workspace,
        Provider::Heroku,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await?;
    if deleted || was_connected {
        access::event(connection, workspace, member_id, EVENT_DISCONNECTED, None).await?;
    }
    Ok(())
}

/// Runs one scheduled collection cycle if a claim was taken. Always releases the lease.
pub(crate) async fn run_scheduled_claim(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: Instant,
) {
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
            StoreRunError::Disconnected
            | StoreRunError::NotConnected
            | StoreRunError::ConnectionChanged => {}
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
