//! Whether the organization applies default code security configurations covering both public
//! and private and internal new repositories with every operator-required scanning feature
//! enabled, and keeps every selected repository attached or enforced to a configuration.
//!
//! The required feature list has no default: the operator chooses from `secret_scanning`,
//! `secret_scanning_push_protection`, `code_scanning_default_setup`, `dependabot_alerts` and
//! `dependabot_security_updates` on this test's page. When unset or empty, or when any listing
//! cannot be read in full, or when a selected repository is still attaching or updating, the test
//! records insufficient evidence, never a pass.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    evaluate::{self, Evaluation, Gap, Source},
    rules::DEFAULT_CODE_SECURITY_CONFIGURATION,
    run,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, Observation, Outcome, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    github_repositories::SelectedRepository,
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The scanning and Dependabot fields of a GitHub code security configuration that an operator
/// may require every default configuration to enable:
/// https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
pub const FEATURES: [&str; 5] = [
    "secret_scanning",
    "secret_scanning_push_protection",
    "code_scanning_default_setup",
    "dependabot_alerts",
    "dependabot_security_updates",
];

fn known_feature(name: &str) -> bool {
    FEATURES
        .iter()
        .any(|feature| feature.eq_ignore_ascii_case(name))
}

/// The scanning and Dependabot features every default code security configuration must enable.
/// Specific to the organization's security policy, so it has no default.
pub const REQUIRED_FEATURES: Parameter = Parameter {
    key: "required_features",
    label: "Required code security features",
    description: "Scanning and Dependabot features every default code security configuration must enable: secret_scanning, secret_scanning_push_protection, code_scanning_default_setup, dependabot_alerts, dependabot_security_updates.",
    kind: Kind::Names,
    default: None,
    valid_name: known_feature,
    name_hint: "secret_scanning, secret_scanning_push_protection, code_scanning_default_setup, dependabot_alerts or dependabot_security_updates",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: DEFAULT_CODE_SECURITY_CONFIGURATION.id,
    parameters: &[REQUIRED_FEATURES],
};

pub const JUDGE: Judge = Judge {
    rule_id: DEFAULT_CODE_SECURITY_CONFIGURATION.id,
    rule_version: DEFAULT_CODE_SECURITY_CONFIGURATION.version,
    judge,
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: DEFAULT_CODE_SECURITY_CONFIGURATION,
    resource_scope: "The organization the GitHub App is installed on, and the repositories selected for the GitHub connection.",
    how_to_fix: "Create or update default code security configurations in the organization's Code security settings so both public and private and internal new repositories enable every required feature, and attach a code security configuration to every selected repository. Choose the required features on this test's page. When evidence is insufficient, accept the Organization administration (read) permission for the GitHub App, or keep a screenshot of the organization's code security configurations and default settings as manual evidence.",
    versions: &[RuleVersion {
        version: DEFAULT_CODE_SECURITY_CONFIGURATION.version,
        checks: "The organization's default code security configurations for public and private and internal repositories, the values of secret scanning, secret scanning push protection, code scanning default setup, Dependabot alerts and Dependabot security updates in each default, and the attachment status of every selected repository across the organization's code security configurations, all read with Organization administration (read).",
        passes_when: "Both public and private and internal repository classes are covered by default code security configurations (a single default for all new repositories, or separate defaults for each class), every feature on the operator's required list is enabled in each covering default, and every selected repository has attachment status attached, enforced or enterprise_enforced.",
        fails_when: "Either repository class has no default code security configuration, a required feature is disabled or not_set in a covering default configuration, or a selected repository is detached, removed, failed, removed_by_enterprise or unattached.",
        insufficient_when: "The GitHub App has not been granted Organization administration (read), GitHub refused or did not return the defaults, configurations or repository attachment listings in full, no required features are set on this test's page, a required feature value was not returned, or a selected repository is still attaching or updating.",
    }],
};

/// One GitHub code security configuration as returned by the configurations and defaults
/// endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub id: u64,
    pub name: String,
    pub target_type: Option<String>,
    pub enforcement: Option<String>,
    pub secret_scanning: Option<String>,
    pub secret_scanning_push_protection: Option<String>,
    pub code_scanning_default_setup: Option<String>,
    pub dependabot_alerts: Option<String>,
    pub dependabot_security_updates: Option<String>,
}

/// One default code security configuration entry from
/// `GET /orgs/{org}/code-security/configurations/defaults`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultConfiguration {
    pub default_for_new_repos: String,
    pub configuration: Configuration,
}

/// One repository's attachment record under a configuration from
/// `GET /orgs/{org}/code-security/configurations/{configuration_id}/repositories`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepositoryAttachment {
    pub repository_id: u64,
    pub full_name: String,
    pub configuration_id: u64,
    pub status: String,
}

/// What was read from GitHub about the organization's code security configurations and repository
/// attachments.
#[derive(Clone, Debug, PartialEq)]
pub struct CodeSecurityFacts {
    pub defaults: Source<Vec<DefaultConfiguration>>,
    pub configurations: Source<Vec<Configuration>>,
    pub attachments: Source<Vec<RepositoryAttachment>>,
}

/// Which new repositories a default configuration covers.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum DefaultScope {
    All,
    Public,
    PrivateAndInternal,
    None,
}

impl DefaultScope {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "all" => Some(Self::All),
            "public" => Some(Self::Public),
            "private_and_internal" => Some(Self::PrivateAndInternal),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Public => "public",
            Self::PrivateAndInternal => "private_and_internal",
            Self::None => "none",
        }
    }

    fn covers_public(self) -> bool {
        matches!(self, Self::All | Self::Public)
    }

    fn covers_private_and_internal(self) -> bool {
        matches!(self, Self::All | Self::PrivateAndInternal)
    }
}

/// A scanning or Dependabot feature setting on a code security configuration.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FeatureState {
    Enabled,
    Disabled,
    NotSet,
}

impl FeatureState {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "enabled" => Some(Self::Enabled),
            "disabled" => Some(Self::Disabled),
            "not_set" => Some(Self::NotSet),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::NotSet => "not_set",
        }
    }
}

/// One of the nine documented repository attachment statuses GitHub returns for a configuration:
/// https://docs.github.com/en/rest/code-security/configurations#get-repositories-associated-with-a-code-security-configuration
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttachmentStatus {
    EnterpriseEnforced,
    Enforced,
    Attached,
    Attaching,
    Updating,
    Detached,
    Removed,
    Failed,
    RemovedByEnterprise,
}

impl AttachmentStatus {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "enterprise_enforced" => Some(Self::EnterpriseEnforced),
            "enforced" => Some(Self::Enforced),
            "attached" => Some(Self::Attached),
            "attaching" => Some(Self::Attaching),
            "updating" => Some(Self::Updating),
            "detached" => Some(Self::Detached),
            "removed" => Some(Self::Removed),
            "failed" => Some(Self::Failed),
            "removed_by_enterprise" => Some(Self::RemovedByEnterprise),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::EnterpriseEnforced => "enterprise_enforced",
            Self::Enforced => "enforced",
            Self::Attached => "attached",
            Self::Attaching => "attaching",
            Self::Updating => "updating",
            Self::Detached => "detached",
            Self::Removed => "removed",
            Self::Failed => "failed",
            Self::RemovedByEnterprise => "removed_by_enterprise",
        }
    }

    fn is_applied(self) -> bool {
        matches!(
            self,
            Self::Attached | Self::Enforced | Self::EnterpriseEnforced
        )
    }

    fn is_transitional(self) -> bool {
        matches!(self, Self::Attaching | Self::Updating)
    }

    /// Lower rank wins when selecting the strongest applied attachment for display.
    fn applied_rank(self) -> u8 {
        match self {
            Self::EnterpriseEnforced => 0,
            Self::Enforced => 1,
            Self::Attached => 2,
            _ => u8::MAX,
        }
    }
}

fn optional_text(record: &Value, field: &str) -> Option<Option<String>> {
    match record.get(field) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(value)) if !value.trim().is_empty() => {
            Some(Some(value.trim().to_owned()))
        }
        Some(_) => None,
    }
}

fn optional_feature(record: &Value, field: &str) -> Option<Option<String>> {
    match record.get(field) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(value)) if FeatureState::parse(value).is_some() => {
            Some(Some(value.clone()))
        }
        Some(_) => None,
    }
}

/// Parses one configuration object from `GET /orgs/{org}/code-security/configurations` or nested
/// inside `GET /orgs/{org}/code-security/configurations/defaults`. Rejects missing IDs, blank
/// names and undocumented feature values.
pub fn parse_configuration(record: &Value) -> Option<Configuration> {
    if !record.is_object() {
        return None;
    }
    let id = record
        .get("id")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0)?;
    let name = record
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())?
        .to_owned();
    Some(Configuration {
        id,
        name,
        target_type: optional_text(record, "target_type")?,
        enforcement: optional_text(record, "enforcement")?,
        secret_scanning: optional_feature(record, "secret_scanning")?,
        secret_scanning_push_protection: optional_feature(
            record,
            "secret_scanning_push_protection",
        )?,
        code_scanning_default_setup: optional_feature(record, "code_scanning_default_setup")?,
        dependabot_alerts: optional_feature(record, "dependabot_alerts")?,
        dependabot_security_updates: optional_feature(record, "dependabot_security_updates")?,
    })
}

/// Parses one default entry from `GET /orgs/{org}/code-security/configurations/defaults`.
pub fn parse_default(record: &Value) -> Option<DefaultConfiguration> {
    if !record.is_object() {
        return None;
    }
    let default_for_new_repos = record
        .get("default_for_new_repos")
        .and_then(Value::as_str)
        .filter(|scope| DefaultScope::parse(scope).is_some())?
        .to_owned();
    let configuration = parse_configuration(record.get("configuration")?)?;
    Some(DefaultConfiguration {
        default_for_new_repos,
        configuration,
    })
}

/// Parses one repository attachment entry from
/// `GET /orgs/{org}/code-security/configurations/{configuration_id}/repositories`.
pub fn parse_attachment(configuration_id: u64, record: &Value) -> Option<RepositoryAttachment> {
    if configuration_id == 0 || !record.is_object() {
        return None;
    }
    let status = record
        .get("status")
        .and_then(Value::as_str)
        .filter(|status| AttachmentStatus::parse(status).is_some())?
        .to_owned();
    let repository = record.get("repository").filter(|repo| repo.is_object())?;
    let repository_id = repository
        .get("id")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0)?;
    let full_name = repository
        .get("full_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())?
        .to_owned();
    Some(RepositoryAttachment {
        repository_id,
        full_name,
        configuration_id,
        status,
    })
}

/// One default configuration as recorded in `judged` for offline replay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedDefault {
    default_for_new_repos: DefaultScope,
    id: u64,
    name: String,
    target_type: Option<String>,
    enforcement: Option<String>,
    secret_scanning: Option<FeatureState>,
    secret_scanning_push_protection: Option<FeatureState>,
    code_scanning_default_setup: Option<FeatureState>,
    dependabot_alerts: Option<FeatureState>,
    dependabot_security_updates: Option<FeatureState>,
}

impl RecordedDefault {
    fn feature(&self, key: &str) -> Option<FeatureState> {
        match key {
            "secret_scanning" => self.secret_scanning,
            "secret_scanning_push_protection" => self.secret_scanning_push_protection,
            "code_scanning_default_setup" => self.code_scanning_default_setup,
            "dependabot_alerts" => self.dependabot_alerts,
            "dependabot_security_updates" => self.dependabot_security_updates,
            _ => None,
        }
    }

    fn from_raw(raw: &DefaultConfiguration) -> Option<Self> {
        let default_for_new_repos = DefaultScope::parse(&raw.default_for_new_repos)?;
        let config = &raw.configuration;
        if config.id == 0 || config.name.trim().is_empty() {
            return None;
        }
        let clean_opt = |value: &Option<String>| -> Option<Option<String>> {
            match value {
                None => Some(None),
                Some(text) if !text.trim().is_empty() => Some(Some(text.trim().to_owned())),
                Some(_) => None,
            }
        };
        let feature = |value: &Option<String>| -> Option<Option<FeatureState>> {
            match value {
                None => Some(None),
                Some(text) => Some(Some(FeatureState::parse(text)?)),
            }
        };
        Some(Self {
            default_for_new_repos,
            id: config.id,
            name: config.name.trim().to_owned(),
            target_type: clean_opt(&config.target_type)?,
            enforcement: clean_opt(&config.enforcement)?,
            secret_scanning: feature(&config.secret_scanning)?,
            secret_scanning_push_protection: feature(&config.secret_scanning_push_protection)?,
            code_scanning_default_setup: feature(&config.code_scanning_default_setup)?,
            dependabot_alerts: feature(&config.dependabot_alerts)?,
            dependabot_security_updates: feature(&config.dependabot_security_updates)?,
        })
    }
}

/// Bounded summary of in-scope repository attachment outcomes recorded in `judged`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttachmentSummary {
    in_scope: usize,
    applied: usize,
    transitional: usize,
    failed: usize,
}

/// What the rule judged, recorded for offline replay with the recorded settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CodeSecurityInputs {
    complete: bool,
    defaults: Vec<RecordedDefault>,
    attachments: Option<AttachmentSummary>,
}

fn valid_inputs(inputs: &CodeSecurityInputs) -> bool {
    if !inputs.complete {
        return inputs.defaults.is_empty() && inputs.attachments.is_none();
    }
    let Some(summary) = inputs.attachments else {
        return false;
    };
    let Some(total) = summary
        .applied
        .checked_add(summary.transitional)
        .and_then(|sum| sum.checked_add(summary.failed))
    else {
        return false;
    };
    if total != summary.in_scope {
        return false;
    }
    let mut seen = BTreeSet::new();
    inputs.defaults.iter().all(|item| {
        item.id > 0
            && !item.name.trim().is_empty()
            && item
                .target_type
                .as_deref()
                .is_none_or(|value| !value.trim().is_empty())
            && item
                .enforcement
                .as_deref()
                .is_none_or(|value| !value.trim().is_empty())
            && seen.insert((item.default_for_new_repos, item.id))
    })
}

fn valid_required_features(settings: &Settings) -> Option<Vec<String>> {
    let required = settings.names(REQUIRED_FEATURES.key)?;
    (!required.is_empty()
        && required
            .iter()
            .all(|name| FEATURES.contains(&name.as_str())))
    .then_some(required)
}

/// Evaluates the rule purely from recorded inputs and recorded settings.
fn outcome(inputs: &CodeSecurityInputs, settings: &Settings) -> Outcome {
    if !inputs.complete {
        return Outcome::InsufficientEvidence;
    }
    let Some(required) = valid_required_features(settings) else {
        return Outcome::InsufficientEvidence;
    };
    let Some(summary) = inputs.attachments else {
        return Outcome::InsufficientEvidence;
    };
    let public_defaults: Vec<&RecordedDefault> = inputs
        .defaults
        .iter()
        .filter(|item| item.default_for_new_repos.covers_public())
        .collect();
    let private_defaults: Vec<&RecordedDefault> = inputs
        .defaults
        .iter()
        .filter(|item| item.default_for_new_repos.covers_private_and_internal())
        .collect();

    let mut has_failure =
        public_defaults.is_empty() || private_defaults.is_empty() || summary.failed > 0;
    let mut has_unknown_feature = false;

    for default in public_defaults.iter().chain(private_defaults.iter()) {
        for feature in &required {
            match default.feature(feature) {
                Some(FeatureState::Enabled) => {}
                Some(FeatureState::Disabled | FeatureState::NotSet) => has_failure = true,
                None => has_unknown_feature = true,
            }
        }
    }

    if has_failure {
        Outcome::Failed
    } else if has_unknown_feature || summary.transitional > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

/// Replays a recorded result strictly from its recorded inputs and settings, using checked
/// arithmetic and rejecting malformed or impossible counts.
fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    let inputs: CodeSecurityInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    (valid_inputs(&inputs) && judged.settings.conforms(PARAMETERS.parameters))
        .then(|| outcome(&inputs, &judged.settings))
}

fn fact(key: String, label: &str, detail: String) -> (String, String, String) {
    (key, label.to_owned(), detail)
}

fn left_out(count: usize) -> (String, String, String) {
    fact(
        "repositories-not-listed".to_owned(),
        "Not listed",
        format!("{count} more in-scope repositories are counted above and not listed here."),
    )
}

fn validate_configuration(config: &Configuration) -> Option<()> {
    if config.id == 0 || config.name.trim().is_empty() {
        return None;
    }
    if config
        .target_type
        .as_deref()
        .is_some_and(|value| value.trim().is_empty())
        || config
            .enforcement
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
    {
        return None;
    }
    for value in [
        &config.secret_scanning,
        &config.secret_scanning_push_protection,
        &config.code_scanning_default_setup,
        &config.dependabot_alerts,
        &config.dependabot_security_updates,
    ] {
        if let Some(state) = value
            && FeatureState::parse(state).is_none()
        {
            return None;
        }
    }
    Some(())
}

/// Effective attachment status of one in-scope repository across all configurations.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RepoResolution {
    Failed {
        config_id: u64,
        status: AttachmentStatus,
    },
    Unattached,
    Transitional {
        config_id: u64,
        status: AttachmentStatus,
    },
    Applied {
        config_id: u64,
        status: AttachmentStatus,
    },
}

impl RepoResolution {
    /// Sort rank placing failures first, transitional second, and applied last so bounded
    /// exports always name every failing or transitional repository before truncating.
    fn priority(&self) -> u8 {
        match self {
            Self::Failed { .. } | Self::Unattached => 0,
            Self::Transitional { .. } => 1,
            Self::Applied { .. } => 2,
        }
    }
}

struct ResolvedRepo {
    id: u64,
    full_name: String,
    resolution: RepoResolution,
}

fn show_feature(state: Option<FeatureState>) -> &'static str {
    state.map_or("not shown", FeatureState::as_str)
}

fn normalize_defaults(raw: &[DefaultConfiguration]) -> Option<Vec<RecordedDefault>> {
    let mut by_key: BTreeMap<(DefaultScope, u64), RecordedDefault> = BTreeMap::new();
    for item in raw {
        let recorded = RecordedDefault::from_raw(item)?;
        let key = (recorded.default_for_new_repos, recorded.id);
        match by_key.get(&key) {
            Some(existing) if existing == &recorded => {}
            Some(_) => return None,
            None => {
                by_key.insert(key, recorded);
            }
        }
    }
    Some(by_key.into_values().collect())
}

fn validate_configurations(raw: &[Configuration]) -> Option<()> {
    let mut by_id: BTreeMap<u64, &Configuration> = BTreeMap::new();
    for config in raw {
        validate_configuration(config)?;
        match by_id.get(&config.id) {
            Some(existing) if *existing == config => {}
            Some(_) => return None,
            None => {
                by_id.insert(config.id, config);
            }
        }
    }
    Some(())
}

fn resolve_repositories(
    selected_repositories: &[SelectedRepository],
    attachments: &[RepositoryAttachment],
) -> Option<(AttachmentSummary, Vec<ResolvedRepo>)> {
    let mut by_config_repo: BTreeMap<(u64, u64), AttachmentStatus> = BTreeMap::new();
    let mut live_names: BTreeMap<u64, String> = BTreeMap::new();
    for item in attachments {
        if item.configuration_id == 0 || item.repository_id == 0 || item.full_name.trim().is_empty()
        {
            return None;
        }
        let status = AttachmentStatus::parse(&item.status)?;
        let key = (item.configuration_id, item.repository_id);
        match by_config_repo.get(&key) {
            Some(existing) if *existing == status => {}
            Some(_) => return None,
            None => {
                by_config_repo.insert(key, status);
            }
        }
        live_names
            .entry(item.repository_id)
            .or_insert_with(|| item.full_name.trim().to_owned());
    }

    let mut per_repo: BTreeMap<u64, Vec<(u64, AttachmentStatus)>> = BTreeMap::new();
    for ((config_id, repo_id), status) in by_config_repo {
        per_repo
            .entry(repo_id)
            .or_default()
            .push((config_id, status));
    }

    let mut selected_by_id: BTreeMap<u64, String> = BTreeMap::new();
    for repo in selected_repositories {
        selected_by_id
            .entry(repo.id.get())
            .or_insert_with(|| repo.full_name.clone());
    }

    let mut applied: usize = 0;
    let mut transitional: usize = 0;
    let mut failed: usize = 0;
    let mut resolved = Vec::with_capacity(selected_by_id.len());

    for (id, stored_name) in selected_by_id {
        let full_name = live_names.remove(&id).unwrap_or(stored_name);
        let entries = per_repo.get(&id).map_or(&[][..], Vec::as_slice);
        let resolution = if let Some(&(config_id, status)) =
            entries.iter().find(|(_, status)| status.is_transitional())
        {
            transitional = transitional.checked_add(1)?;
            RepoResolution::Transitional { config_id, status }
        } else if let Some(&(config_id, status)) = entries
            .iter()
            .filter(|(_, status)| status.is_applied())
            .min_by_key(|(config_id, status)| (status.applied_rank(), *config_id))
        {
            applied = applied.checked_add(1)?;
            RepoResolution::Applied { config_id, status }
        } else if let Some(&(config_id, status)) = entries.first() {
            failed = failed.checked_add(1)?;
            RepoResolution::Failed { config_id, status }
        } else {
            failed = failed.checked_add(1)?;
            RepoResolution::Unattached
        };
        resolved.push(ResolvedRepo {
            id,
            full_name,
            resolution,
        });
    }

    resolved.sort_by(|left, right| {
        (left.resolution.priority(), &left.full_name, left.id).cmp(&(
            right.resolution.priority(),
            &right.full_name,
            right.id,
        ))
    });

    let in_scope = applied.checked_add(transitional)?.checked_add(failed)?;
    Some((
        AttachmentSummary {
            in_scope,
            applied,
            transitional,
            failed,
        },
        resolved,
    ))
}

fn unread_result(
    workspace: &str,
    target: Target,
    facts: &CodeSecurityFacts,
    validation_failed: bool,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let invalid = Gap::because(CoverageReason::SourceUnavailable);
    let listings = [
        (
            "code-security-defaults",
            "Default code security configurations",
            facts.defaults.as_ref().map(Vec::len).map_err(|gap| *gap),
        ),
        (
            "code-security-configurations",
            "Code security configurations",
            facts
                .configurations
                .as_ref()
                .map(Vec::len)
                .map_err(|gap| *gap),
        ),
        (
            "code-security-attachments",
            "Configuration repository attachments",
            facts.attachments.as_ref().map(Vec::len).map_err(|gap| *gap),
        ),
    ];

    let mut gaps: Vec<Gap> = Vec::new();
    let mut failed_listings = 0usize;
    for (_, _, source) in &listings {
        if let Err(gap) = source {
            failed_listings += 1;
            if !gaps.contains(gap) {
                gaps.push(*gap);
            }
        }
    }
    if validation_failed && !gaps.contains(&invalid) {
        gaps.push(invalid);
    }

    let detail = if validation_failed {
        vec![fact(
            "code-security-configurations".to_owned(),
            "Code security configurations",
            "Not read: GitHub returned an unexpected or inconsistent code security configuration response.".to_owned(),
        )]
    } else if failed_listings == listings.len() && gaps.len() == 1 {
        vec![fact(
            "code-security-configurations".to_owned(),
            "Code security configurations",
            evaluate::unread(&gaps[0]),
        )]
    } else {
        listings
            .into_iter()
            .map(|(key, label, source)| match source {
                Ok(count) => fact(key.to_owned(), label, format!("{count} records read.")),
                Err(gap) => fact(key.to_owned(), label, evaluate::unread(&gap)),
            })
            .collect()
    };

    let inputs = CodeSecurityInputs {
        complete: false,
        defaults: Vec::new(),
        attachments: None,
    };
    let decided = outcome(&inputs, settings);
    run::result(
        workspace,
        DEFAULT_CODE_SECURITY_CONFIGURATION,
        target,
        Evaluation {
            outcome: decided,
            gaps,
            facts: detail,
            named: None,
        },
        started_at,
        finished_at,
    )
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone())
}

/// Evaluates `github.default-code-security-configuration` for the organization, recording the
/// defaults, in-scope repository attachment statuses, and the operator's required features so
/// offline replay reproduces the exact verdict.
pub fn result(
    workspace: &str,
    target: Target,
    facts: &CodeSecurityFacts,
    selected_repositories: &[SelectedRepository],
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (Ok(raw_defaults), Ok(raw_configurations), Ok(raw_attachments)) =
        (&facts.defaults, &facts.configurations, &facts.attachments)
    else {
        return unread_result(
            workspace,
            target,
            facts,
            false,
            settings,
            started_at,
            finished_at,
        );
    };

    let (Some(defaults), Some(()), Some((summary, resolved_repos))) = (
        normalize_defaults(raw_defaults),
        validate_configurations(raw_configurations),
        resolve_repositories(selected_repositories, raw_attachments),
    ) else {
        return unread_result(
            workspace,
            target,
            facts,
            true,
            settings,
            started_at,
            finished_at,
        );
    };

    let public_defaults: Vec<&RecordedDefault> = defaults
        .iter()
        .filter(|item| item.default_for_new_repos.covers_public())
        .collect();
    let private_defaults: Vec<&RecordedDefault> = defaults
        .iter()
        .filter(|item| item.default_for_new_repos.covers_private_and_internal())
        .collect();

    let mut detail: Vec<(String, String, String)> = Vec::new();

    let coverage_summary = if defaults.is_empty() {
        "No default code security configuration is set for public or private and internal new repositories.".to_owned()
    } else {
        let public_state = if public_defaults.is_empty() {
            "public: none"
        } else {
            "public: covered"
        };
        let private_state = if private_defaults.is_empty() {
            "private_and_internal: none"
        } else {
            "private_and_internal: covered"
        };
        format!(
            "{} default code security configuration(s) read ({public_state}; {private_state}).",
            defaults.len()
        )
    };
    detail.push(fact(
        "default-configurations".to_owned(),
        "Default code security configurations",
        coverage_summary,
    ));

    for item in &defaults {
        detail.push(fact(
            format!("default-{}-{}", item.default_for_new_repos.as_str(), item.id),
            &format!(
                "Default for {} ({})",
                item.default_for_new_repos.as_str(),
                item.name
            ),
            format!(
                "Configuration \"{}\" (ID {}, default_for_new_repos: {}, target_type: {}, enforcement: {}): secret_scanning={}, secret_scanning_push_protection={}, code_scanning_default_setup={}, dependabot_alerts={}, dependabot_security_updates={}.",
                item.name,
                item.id,
                item.default_for_new_repos.as_str(),
                item.target_type.as_deref().unwrap_or("not shown"),
                item.enforcement.as_deref().unwrap_or("not shown"),
                show_feature(item.secret_scanning),
                show_feature(item.secret_scanning_push_protection),
                show_feature(item.code_scanning_default_setup),
                show_feature(item.dependabot_alerts),
                show_feature(item.dependabot_security_updates),
            ),
        ));
    }

    let required = valid_required_features(settings);
    let mut gaps: Vec<Gap> = Vec::new();

    if let Some(required_list) = &required {
        let mut issues: Vec<String> = Vec::new();
        let mut unknown_feature = false;
        if public_defaults.is_empty() {
            issues.push("no default configuration covers public repositories".to_owned());
        }
        if private_defaults.is_empty() {
            issues.push(
                "no default configuration covers private and internal repositories".to_owned(),
            );
        }
        for item in public_defaults.iter().chain(private_defaults.iter()) {
            for feature in required_list {
                match item.feature(feature) {
                    Some(FeatureState::Enabled) => {}
                    Some(state) => issues.push(format!(
                        "{} ({}) has {}={}",
                        item.name,
                        item.default_for_new_repos.as_str(),
                        feature,
                        state.as_str()
                    )),
                    None => {
                        unknown_feature = true;
                        issues.push(format!(
                            "{} ({}) did not show {}",
                            item.name,
                            item.default_for_new_repos.as_str(),
                            feature
                        ));
                    }
                }
            }
        }
        if unknown_feature {
            gaps.push(Gap::because(CoverageReason::SourceUnavailable));
        }
        if !issues.is_empty() {
            issues.sort();
            issues.dedup();
            detail.push(fact(
                "required-features-check".to_owned(),
                "Required features check",
                format!("{}.", issues.join("; ")),
            ));
        }
    }

    let repo_summary = if summary.in_scope == 0 {
        "0 in-scope repositories selected.".to_owned()
    } else {
        format!(
            "{} in-scope repositories: {} applied, {} transitional (attaching/updating), {} not applied.",
            summary.in_scope, summary.applied, summary.transitional, summary.failed
        )
    };
    detail.push(fact(
        "in-scope-repositories".to_owned(),
        "In-scope repositories",
        repo_summary,
    ));

    let repo_facts: Vec<(String, String, String)> = resolved_repos
        .iter()
        .map(|repo| {
            let description = match &repo.resolution {
                RepoResolution::Applied { config_id, status }
                | RepoResolution::Transitional { config_id, status }
                | RepoResolution::Failed { config_id, status } => format!(
                    "{} (ID {}): status {} (configuration ID {}).",
                    repo.full_name,
                    repo.id,
                    status.as_str(),
                    config_id
                ),
                RepoResolution::Unattached => format!(
                    "{} (ID {}): status unattached (no code security configuration attached).",
                    repo.full_name, repo.id
                ),
            };
            fact(
                format!("repository-{}", repo.id),
                &format!("Repository {}", repo.full_name),
                description,
            )
        })
        .collect();

    let inputs = CodeSecurityInputs {
        complete: true,
        defaults,
        attachments: Some(summary),
    };
    let decided = outcome(&inputs, settings);
    let waiting_for_setting = required.is_none();
    let judged = serde_json::to_value(&inputs).unwrap_or_default();

    let keeping = |kept: usize| {
        let mut facts = detail.clone();
        facts.extend(repo_facts[..kept].iter().cloned());
        if kept < repo_facts.len() {
            facts.push(left_out(repo_facts.len() - kept));
        }
        let mut result = run::result(
            workspace,
            DEFAULT_CODE_SECURITY_CONFIGURATION,
            target.clone(),
            Evaluation {
                outcome: decided,
                gaps: gaps.clone(),
                facts,
                named: None,
            },
            started_at,
            finished_at,
        );
        if waiting_for_setting {
            result = result.undecided(vec![Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: format!(
                    "{} is not set (or empty), and the verdict depends on it. Choose at least one required feature on this test's page.",
                    REQUIRED_FEATURES.label
                ),
                source: "Open Compliance test settings".to_owned(),
                observed_at: finished_at,
            }]);
        }
        result
            .with_judged(judged.clone())
            .with_settings(settings.clone())
    };
    run::fitting(workspace, repo_facts.len(), keeping)
}
