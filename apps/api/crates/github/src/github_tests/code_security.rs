//! Whether the organization applies default code security configurations covering both public
//! and private and internal new repositories with every operator-required scanning feature
//! enabled, and keeps every selected repository attached or enforced to a configuration that
//! enables every operator-required scanning feature.
//!
//! The required feature list has no default: the operator chooses from `secret_scanning`,
//! `secret_scanning_push_protection`, `code_scanning_default_setup`, `dependabot_alerts` and
//! `dependabot_security_updates` on this test's page. When unset or empty, or when any listing
//! cannot be read in full, or when a required feature is omitted or an applied configuration
//! cannot be resolved, or when a selected repository is still attaching or updating, the test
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
        CheckResult, CoverageReason, FailingResource, Observation, Outcome, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    github_repositories::SelectedRepository,
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The scanning and Dependabot fields of a GitHub code security configuration that an operator
/// may require every default configuration and every selected repository's applied configuration
/// to enable:
/// - https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
/// - https://docs.github.com/en/rest/code-security/configurations#get-code-security-configurations-for-an-organization
pub(crate) const FEATURES: [&str; 5] = [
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

/// The scanning and Dependabot features every default code security configuration and every
/// selected repository's applied configuration must enable. Specific to the organization's
/// security policy, so it has no default.
pub const REQUIRED_FEATURES: Parameter = Parameter {
    key: "required_features",
    label: "Required code security features",
    description: "Scanning and Dependabot features every default code security configuration and every selected repository's applied configuration must enable: secret_scanning, secret_scanning_push_protection, code_scanning_default_setup, dependabot_alerts, dependabot_security_updates.",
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
    how_to_fix: "Create or update default code security configurations in the organization's Code security settings so both public and private and internal new repositories enable every required feature, and attach every selected repository to a code security configuration that enables every required feature. Choose the required features on this test's page. When evidence is insufficient, accept the Organization administration (read) permission for the GitHub App, or keep a screenshot of the organization's code security configurations and default settings as manual evidence.",
    versions: &[RuleVersion {
        version: DEFAULT_CODE_SECURITY_CONFIGURATION.version,
        why_it_matters: Some(
            "A repository can miss important security checks when the team’s settings do not apply to it.",
        ),
        checks: "The organization's default code security configurations for public and private and internal repositories, the organization's code security configurations and their values of secret scanning, secret scanning push protection, code scanning default setup, Dependabot alerts and Dependabot security updates, and the attachment status and applied configuration of every selected repository, all read with Organization administration (read).",
        passes_when: "Both public and private and internal repository classes are covered by default code security configurations (a single default for all new repositories, or separate defaults for each class), every feature on the operator's required list is enabled in each covering default, and every selected repository has attachment status attached, enforced or enterprise_enforced under a configuration that enables every required feature.",
        fails_when: "Either repository class has no default code security configuration, a required feature is disabled or not_set in a covering default configuration or in the configuration applied to a selected repository, or a selected repository is detached, removed, failed, removed_by_enterprise or unattached.",
        insufficient_when: "The GitHub App has not been granted Organization administration (read), GitHub refused or did not return the defaults, configurations or repository attachment listings in full, no required features are set on this test's page, a required feature value was not returned on a covering default or applied configuration, a selected repository's applied configuration could not be resolved, or a selected repository is still attaching or updating.",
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

/// Which new repositories a default configuration covers:
/// https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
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

/// A scanning or Dependabot feature setting on a code security configuration (`enabled`,
/// `disabled`, `not_set`, or omitted/`null`):
/// - https://docs.github.com/en/rest/code-security/configurations#get-code-security-configurations-for-an-organization
/// - https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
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
/// names and undocumented feature values:
/// - https://docs.github.com/en/rest/code-security/configurations#get-code-security-configurations-for-an-organization
/// - https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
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

/// Parses one default entry from `GET /orgs/{org}/code-security/configurations/defaults`:
/// https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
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
/// `GET /orgs/{org}/code-security/configurations/{configuration_id}/repositories`:
/// https://docs.github.com/en/rest/code-security/configurations#get-repositories-associated-with-a-code-security-configuration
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FeatureStates {
    secret_scanning: Option<FeatureState>,
    secret_scanning_push_protection: Option<FeatureState>,
    code_scanning_default_setup: Option<FeatureState>,
    dependabot_alerts: Option<FeatureState>,
    dependabot_security_updates: Option<FeatureState>,
}

impl FeatureStates {
    fn from_raw(config: &Configuration) -> Option<Self> {
        let parse_opt = |value: &Option<String>| -> Option<Option<FeatureState>> {
            match value {
                None => Some(None),
                Some(text) => Some(Some(FeatureState::parse(text)?)),
            }
        };
        Some(Self {
            secret_scanning: parse_opt(&config.secret_scanning)?,
            secret_scanning_push_protection: parse_opt(&config.secret_scanning_push_protection)?,
            code_scanning_default_setup: parse_opt(&config.code_scanning_default_setup)?,
            dependabot_alerts: parse_opt(&config.dependabot_alerts)?,
            dependabot_security_updates: parse_opt(&config.dependabot_security_updates)?,
        })
    }

    fn get(self, key: &str) -> Option<FeatureState> {
        match key {
            "secret_scanning" => self.secret_scanning,
            "secret_scanning_push_protection" => self.secret_scanning_push_protection,
            "code_scanning_default_setup" => self.code_scanning_default_setup,
            "dependabot_alerts" => self.dependabot_alerts,
            "dependabot_security_updates" => self.dependabot_security_updates,
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NormalizedConfiguration {
    id: u64,
    name: String,
    target_type: Option<String>,
    enforcement: Option<String>,
    features: FeatureStates,
}

impl NormalizedConfiguration {
    fn from_raw(config: &Configuration) -> Option<Self> {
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
        Some(Self {
            id: config.id,
            name: config.name.trim().to_owned(),
            target_type: clean_opt(&config.target_type)?,
            enforcement: clean_opt(&config.enforcement)?,
            features: FeatureStates::from_raw(config)?,
        })
    }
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
    fn features(&self) -> FeatureStates {
        FeatureStates {
            secret_scanning: self.secret_scanning,
            secret_scanning_push_protection: self.secret_scanning_push_protection,
            code_scanning_default_setup: self.code_scanning_default_setup,
            dependabot_alerts: self.dependabot_alerts,
            dependabot_security_updates: self.dependabot_security_updates,
        }
    }

    fn feature(&self, key: &str) -> Option<FeatureState> {
        self.features().get(key)
    }

    fn normalized_configuration(&self) -> NormalizedConfiguration {
        NormalizedConfiguration {
            id: self.id,
            name: self.name.trim().to_owned(),
            target_type: self.target_type.as_deref().map(|v| v.trim().to_owned()),
            enforcement: self.enforcement.as_deref().map(|v| v.trim().to_owned()),
            features: self.features(),
        }
    }

    fn from_raw(raw: &DefaultConfiguration) -> Option<Self> {
        let default_for_new_repos = DefaultScope::parse(&raw.default_for_new_repos)?;
        let config = NormalizedConfiguration::from_raw(&raw.configuration)?;
        Some(Self {
            default_for_new_repos,
            id: config.id,
            name: config.name,
            target_type: config.target_type,
            enforcement: config.enforcement,
            secret_scanning: config.features.secret_scanning,
            secret_scanning_push_protection: config.features.secret_scanning_push_protection,
            code_scanning_default_setup: config.features.code_scanning_default_setup,
            dependabot_alerts: config.features.dependabot_alerts,
            dependabot_security_updates: config.features.dependabot_security_updates,
        })
    }
}

/// One resolved code security configuration applied to at least one in-scope repository,
/// recorded in `judged` for offline replay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedAppliedConfiguration {
    id: u64,
    name: String,
    repository_count: usize,
    secret_scanning: Option<FeatureState>,
    secret_scanning_push_protection: Option<FeatureState>,
    code_scanning_default_setup: Option<FeatureState>,
    dependabot_alerts: Option<FeatureState>,
    dependabot_security_updates: Option<FeatureState>,
}

impl RecordedAppliedConfiguration {
    fn features(&self) -> FeatureStates {
        FeatureStates {
            secret_scanning: self.secret_scanning,
            secret_scanning_push_protection: self.secret_scanning_push_protection,
            code_scanning_default_setup: self.code_scanning_default_setup,
            dependabot_alerts: self.dependabot_alerts,
            dependabot_security_updates: self.dependabot_security_updates,
        }
    }

    fn feature(&self, key: &str) -> Option<FeatureState> {
        self.features().get(key)
    }
}

/// Worst observed state of one feature across applied configurations omitted from
/// `applied_configurations` to stay within `portable::MAX_BYTES`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum OmittedFeatureState {
    Enabled,
    NotShown,
    NotEnabled,
}

impl OmittedFeatureState {
    fn merge(self, state: Option<FeatureState>) -> Self {
        match (self, state) {
            (Self::NotEnabled, _) | (_, Some(FeatureState::Disabled | FeatureState::NotSet)) => {
                Self::NotEnabled
            }
            (Self::NotShown, _) | (_, None) => Self::NotShown,
            (Self::Enabled, Some(FeatureState::Enabled)) => Self::Enabled,
        }
    }
}

/// Constant-size aggregate of applied configurations omitted from `applied_configurations` so the
/// portable export stays within `portable::MAX_BYTES` while preserving exact offline replay for
/// every `required_features` setting.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OmittedAppliedConfigurations {
    configuration_count: usize,
    repository_count: usize,
    secret_scanning: OmittedFeatureState,
    secret_scanning_push_protection: OmittedFeatureState,
    code_scanning_default_setup: OmittedFeatureState,
    dependabot_alerts: OmittedFeatureState,
    dependabot_security_updates: OmittedFeatureState,
}

impl OmittedAppliedConfigurations {
    fn from_configs(configs: &[&RecordedAppliedConfiguration]) -> Option<Self> {
        if configs.is_empty() {
            return None;
        }
        let mut repository_count: usize = 0;
        let mut secret_scanning = OmittedFeatureState::Enabled;
        let mut secret_scanning_push_protection = OmittedFeatureState::Enabled;
        let mut code_scanning_default_setup = OmittedFeatureState::Enabled;
        let mut dependabot_alerts = OmittedFeatureState::Enabled;
        let mut dependabot_security_updates = OmittedFeatureState::Enabled;

        for config in configs {
            repository_count = repository_count.checked_add(config.repository_count)?;
            secret_scanning = secret_scanning.merge(config.secret_scanning);
            secret_scanning_push_protection =
                secret_scanning_push_protection.merge(config.secret_scanning_push_protection);
            code_scanning_default_setup =
                code_scanning_default_setup.merge(config.code_scanning_default_setup);
            dependabot_alerts = dependabot_alerts.merge(config.dependabot_alerts);
            dependabot_security_updates =
                dependabot_security_updates.merge(config.dependabot_security_updates);
        }

        Some(Self {
            configuration_count: configs.len(),
            repository_count,
            secret_scanning,
            secret_scanning_push_protection,
            code_scanning_default_setup,
            dependabot_alerts,
            dependabot_security_updates,
        })
    }

    fn feature(self, key: &str) -> Option<OmittedFeatureState> {
        match key {
            "secret_scanning" => Some(self.secret_scanning),
            "secret_scanning_push_protection" => Some(self.secret_scanning_push_protection),
            "code_scanning_default_setup" => Some(self.code_scanning_default_setup),
            "dependabot_alerts" => Some(self.dependabot_alerts),
            "dependabot_security_updates" => Some(self.dependabot_security_updates),
            _ => None,
        }
    }
}

/// Bounded summary of in-scope repository attachment outcomes recorded in `judged`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttachmentSummary {
    in_scope: usize,
    applied: usize,
    unresolved: usize,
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
    applied_configurations: Vec<RecordedAppliedConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omitted_applied: Option<OmittedAppliedConfigurations>,
}

impl CodeSecurityInputs {
    fn incomplete() -> Self {
        Self {
            complete: false,
            defaults: Vec::new(),
            attachments: None,
            applied_configurations: Vec::new(),
            omitted_applied: None,
        }
    }
}

fn valid_inputs(inputs: &CodeSecurityInputs) -> bool {
    if !inputs.complete {
        return inputs.defaults.is_empty()
            && inputs.attachments.is_none()
            && inputs.applied_configurations.is_empty()
            && inputs.omitted_applied.is_none();
    }
    let Some(summary) = inputs.attachments else {
        return false;
    };
    let Some(total) = summary
        .applied
        .checked_add(summary.unresolved)
        .and_then(|sum| sum.checked_add(summary.transitional))
        .and_then(|sum| sum.checked_add(summary.failed))
    else {
        return false;
    };
    if total != summary.in_scope {
        return false;
    }

    let mut seen_defaults = BTreeSet::new();
    let mut default_configs: BTreeMap<u64, NormalizedConfiguration> = BTreeMap::new();
    for item in &inputs.defaults {
        if item.id == 0
            || item.name.trim().is_empty()
            || item
                .target_type
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            || item
                .enforcement
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            || !seen_defaults.insert((item.default_for_new_repos, item.id))
        {
            return false;
        }
        let normalized = item.normalized_configuration();
        match default_configs.get(&item.id) {
            Some(existing) if *existing == normalized => {}
            Some(_) => return false,
            None => {
                default_configs.insert(item.id, normalized);
            }
        }
    }

    let mut previous_id: Option<u64> = None;
    let mut applied_counted: usize = 0;
    for config in &inputs.applied_configurations {
        if config.id == 0
            || config.name.trim().is_empty()
            || config.repository_count == 0
            || previous_id.is_some_and(|prev| config.id <= prev)
        {
            return false;
        }
        if let Some(default_cfg) = default_configs.get(&config.id)
            && (default_cfg.name != config.name.trim() || default_cfg.features != config.features())
        {
            return false;
        }
        previous_id = Some(config.id);
        let Some(sum) = applied_counted.checked_add(config.repository_count) else {
            return false;
        };
        applied_counted = sum;
    }

    if let Some(omitted) = inputs.omitted_applied {
        if omitted.configuration_count == 0
            || omitted.repository_count < omitted.configuration_count
        {
            return false;
        }
        let Some(sum) = applied_counted.checked_add(omitted.repository_count) else {
            return false;
        };
        applied_counted = sum;
    }

    applied_counted == summary.applied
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

    for config in &inputs.applied_configurations {
        for feature in &required {
            match config.feature(feature) {
                Some(FeatureState::Enabled) => {}
                Some(FeatureState::Disabled | FeatureState::NotSet) => has_failure = true,
                None => has_unknown_feature = true,
            }
        }
    }

    if let Some(omitted) = inputs.omitted_applied {
        for feature in &required {
            match omitted.feature(feature) {
                Some(OmittedFeatureState::Enabled) => {}
                Some(OmittedFeatureState::NotEnabled) => has_failure = true,
                Some(OmittedFeatureState::NotShown) | None => has_unknown_feature = true,
            }
        }
    }

    if has_failure {
        Outcome::Failed
    } else if has_unknown_feature || summary.unresolved > 0 || summary.transitional > 0 {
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

/// Effective attachment and configuration state of one in-scope repository across all
/// configurations.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RepoResolution {
    Failed {
        config_id: u64,
        status: AttachmentStatus,
    },
    Unattached,
    AppliedNonCompliant {
        config_id: u64,
        config_name: String,
        status: AttachmentStatus,
        not_enabled: Vec<(String, FeatureState)>,
        not_shown: Vec<String>,
    },
    Unresolved {
        config_id: u64,
        status: AttachmentStatus,
    },
    AppliedMissingFeatures {
        config_id: u64,
        config_name: String,
        status: AttachmentStatus,
        not_shown: Vec<String>,
    },
    Transitional {
        config_id: u64,
        status: AttachmentStatus,
    },
    Applied {
        config_id: u64,
        config_name: String,
        status: AttachmentStatus,
    },
}

impl RepoResolution {
    /// Sort rank placing hard failures first, incomplete/transitional repositories second, and
    /// passing applied repositories last so bounded exports always name failing and incomplete
    /// repositories before truncating.
    fn priority(&self) -> u8 {
        match self {
            Self::Failed { .. } | Self::Unattached | Self::AppliedNonCompliant { .. } => 0,
            Self::Unresolved { .. }
            | Self::AppliedMissingFeatures { .. }
            | Self::Transitional { .. } => 1,
            Self::Applied { .. } => 2,
        }
    }
}

struct ResolvedRepo {
    id: u64,
    full_name: String,
    resolution: RepoResolution,
}

struct ResolvedRepositories {
    summary: AttachmentSummary,
    applied_configurations: Vec<RecordedAppliedConfiguration>,
    repositories: Vec<ResolvedRepo>,
    any_missing_required_feature: bool,
}

#[derive(Clone, Copy)]
enum Trimmable {
    Repo(usize),
    AppliedConfig(usize),
}

fn config_priority(config: &RecordedAppliedConfiguration, required: Option<&[String]>) -> u8 {
    let Some(required) = required else {
        return 2;
    };
    let mut missing = false;
    for feature in required {
        match config.feature(feature) {
            Some(FeatureState::Enabled) => {}
            Some(FeatureState::Disabled | FeatureState::NotSet) => return 0,
            None => missing = true,
        }
    }
    if missing { 1 } else { 2 }
}

fn show_feature(state: Option<FeatureState>) -> &'static str {
    state.map_or("not shown", FeatureState::as_str)
}

fn normalize_defaults(raw: &[DefaultConfiguration]) -> Option<Vec<RecordedDefault>> {
    let mut by_key: BTreeMap<(DefaultScope, u64), RecordedDefault> = BTreeMap::new();
    let mut by_id: BTreeMap<u64, NormalizedConfiguration> = BTreeMap::new();
    for item in raw {
        let recorded = RecordedDefault::from_raw(item)?;
        let normalized = recorded.normalized_configuration();
        match by_id.get(&recorded.id) {
            Some(existing) if *existing == normalized => {}
            Some(_) => return None,
            None => {
                by_id.insert(recorded.id, normalized);
            }
        }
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

/// Normalizes organization code security configurations and merges default configuration objects
/// so every configuration returned by `/code-security/configurations` or
/// `/code-security/configurations/defaults` can be resolved by ID, rejecting inconsistent
/// duplicates across either listing:
/// - https://docs.github.com/en/rest/code-security/configurations#get-code-security-configurations-for-an-organization
/// - https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
fn normalize_configurations(
    raw: &[Configuration],
    defaults: &[RecordedDefault],
) -> Option<BTreeMap<u64, NormalizedConfiguration>> {
    let mut by_id: BTreeMap<u64, NormalizedConfiguration> = BTreeMap::new();
    for config in raw {
        let normalized = NormalizedConfiguration::from_raw(config)?;
        match by_id.get(&normalized.id) {
            Some(existing) if *existing == normalized => {}
            Some(_) => return None,
            None => {
                by_id.insert(normalized.id, normalized);
            }
        }
    }
    for item in defaults {
        let normalized = item.normalized_configuration();
        match by_id.get(&normalized.id) {
            Some(existing) if *existing == normalized => {}
            Some(_) => return None,
            None => {
                by_id.insert(normalized.id, normalized);
            }
        }
    }
    Some(by_id)
}

/// Resolves each selected repository's effective attachment status and verifies its applied
/// configuration's feature states against `required`:
/// - https://docs.github.com/en/rest/code-security/configurations#get-code-security-configurations-for-an-organization
/// - https://docs.github.com/en/rest/code-security/configurations#get-repositories-associated-with-a-code-security-configuration
fn resolve_repositories(
    selected_repositories: &[SelectedRepository],
    attachments: &[RepositoryAttachment],
    configurations: &BTreeMap<u64, NormalizedConfiguration>,
    required: Option<&[String]>,
) -> Option<ResolvedRepositories> {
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
    let mut unresolved: usize = 0;
    let mut transitional: usize = 0;
    let mut failed: usize = 0;
    let mut any_missing_required_feature = false;
    let mut applied_counts: BTreeMap<u64, usize> = BTreeMap::new();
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
            if let Some(config) = configurations.get(&config_id) {
                applied = applied.checked_add(1)?;
                let count = applied_counts.entry(config.id).or_insert(0);
                *count = count.checked_add(1)?;

                if let Some(required_list) = required {
                    let mut not_enabled = Vec::new();
                    let mut not_shown = Vec::new();
                    for feature in required_list {
                        match config.features.get(feature) {
                            Some(FeatureState::Enabled) => {}
                            Some(state) => not_enabled.push((feature.clone(), state)),
                            None => not_shown.push(feature.clone()),
                        }
                    }
                    if !not_shown.is_empty() {
                        any_missing_required_feature = true;
                    }
                    if !not_enabled.is_empty() {
                        RepoResolution::AppliedNonCompliant {
                            config_id,
                            config_name: config.name.clone(),
                            status,
                            not_enabled,
                            not_shown,
                        }
                    } else if !not_shown.is_empty() {
                        RepoResolution::AppliedMissingFeatures {
                            config_id,
                            config_name: config.name.clone(),
                            status,
                            not_shown,
                        }
                    } else {
                        RepoResolution::Applied {
                            config_id,
                            config_name: config.name.clone(),
                            status,
                        }
                    }
                } else {
                    RepoResolution::Applied {
                        config_id,
                        config_name: config.name.clone(),
                        status,
                    }
                }
            } else {
                unresolved = unresolved.checked_add(1)?;
                RepoResolution::Unresolved { config_id, status }
            }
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

    let mut applied_configurations = Vec::with_capacity(applied_counts.len());
    for (config_id, repository_count) in applied_counts {
        let config = configurations.get(&config_id)?;
        applied_configurations.push(RecordedAppliedConfiguration {
            id: config.id,
            name: config.name.clone(),
            repository_count,
            secret_scanning: config.features.secret_scanning,
            secret_scanning_push_protection: config.features.secret_scanning_push_protection,
            code_scanning_default_setup: config.features.code_scanning_default_setup,
            dependabot_alerts: config.features.dependabot_alerts,
            dependabot_security_updates: config.features.dependabot_security_updates,
        });
    }

    let in_scope = applied
        .checked_add(unresolved)?
        .checked_add(transitional)?
        .checked_add(failed)?;
    Some(ResolvedRepositories {
        summary: AttachmentSummary {
            in_scope,
            applied,
            unresolved,
            transitional,
            failed,
        },
        applied_configurations,
        repositories: resolved,
        any_missing_required_feature,
    })
}

fn export_too_large(
    workspace: &str,
    target: Target,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let inputs = CodeSecurityInputs::incomplete();
    let decided = outcome(&inputs, settings);
    run::result(
        workspace,
        DEFAULT_CODE_SECURITY_CONFIGURATION,
        target,
        Evaluation {
            outcome: decided,
            gaps: vec![Gap::because(CoverageReason::SourceUnavailable)],
            facts: vec![fact(
                "evidence-gap-export-size".to_owned(),
                "Evidence gap",
                "The check record could not fit in one portable export even after omitting every optional list, so the check could not be judged for offline replay.".to_owned(),
            )],
            named: None,
        },
        started_at,
        finished_at,
    )
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone())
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
    let invalid = Gap::not_stated("usable code security settings");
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

    let inputs = CodeSecurityInputs::incomplete();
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
/// defaults, applied configurations, in-scope repository attachment statuses, and the operator's
/// required features so offline replay reproduces the exact verdict within `portable::MAX_BYTES`.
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

    let required = valid_required_features(settings);
    let Some(defaults) = normalize_defaults(raw_defaults) else {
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
    let Some(configurations) = normalize_configurations(raw_configurations, &defaults) else {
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
    let Some(ResolvedRepositories {
        summary,
        applied_configurations,
        repositories: resolved_repos,
        any_missing_required_feature,
    }) = resolve_repositories(
        selected_repositories,
        raw_attachments,
        &configurations,
        required.as_deref(),
    )
    else {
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

    let mut gaps: Vec<Gap> = Vec::new();
    let mut unknown_default_feature = false;
    let mut failing = Vec::new();

    if let Some(required_list) = &required {
        let mut issues: Vec<String> = Vec::new();
        if public_defaults.is_empty() {
            issues.push("no default configuration covers public repositories".to_owned());
        }
        if private_defaults.is_empty() {
            issues.push(
                "no default configuration covers private and internal repositories".to_owned(),
            );
        }
        for item in public_defaults.iter().chain(private_defaults.iter()) {
            let mut disabled = false;
            for feature in required_list {
                match item.feature(feature) {
                    Some(FeatureState::Enabled) => {}
                    Some(state) => {
                        disabled = true;
                        issues.push(format!(
                            "{} ({}) has {}={}",
                            item.name,
                            item.default_for_new_repos.as_str(),
                            feature,
                            state.as_str()
                        ));
                    }
                    None => {
                        unknown_default_feature = true;
                        issues.push(format!(
                            "{} ({}) did not show {}",
                            item.name,
                            item.default_for_new_repos.as_str(),
                            feature
                        ));
                    }
                }
            }
            if disabled {
                failing.push(FailingResource::new(
                    format!("github-code-security-configuration/{}", item.id),
                    &item.name,
                ));
            }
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

    if unknown_default_feature || any_missing_required_feature || summary.unresolved > 0 {
        gaps.push(Gap::not_stated(
            "every code security setting this test needs",
        ));
    }

    // A missing default has no configuration ID. An attachment in transition
    // cannot be judged even when a different repository has already failed.
    let failing = (gaps.is_empty()
        && summary.transitional == 0
        && !public_defaults.is_empty()
        && !private_defaults.is_empty())
    .then(|| {
        for repo in &resolved_repos {
            if matches!(
                repo.resolution,
                RepoResolution::Failed { .. }
                    | RepoResolution::Unattached
                    | RepoResolution::AppliedNonCompliant { .. }
            ) {
                failing.push(FailingResource::new(
                    format!("github-repository/{}", repo.id),
                    &repo.full_name,
                ));
            }
        }
        failing
    });

    let repo_summary = if summary.in_scope == 0 {
        "0 in-scope repositories selected.".to_owned()
    } else {
        let mut parts = vec![format!("{} applied", summary.applied)];
        if required.is_some() {
            let compliant = resolved_repos
                .iter()
                .filter(|repo| matches!(repo.resolution, RepoResolution::Applied { .. }))
                .count();
            let non_compliant = resolved_repos
                .iter()
                .filter(|repo| {
                    matches!(repo.resolution, RepoResolution::AppliedNonCompliant { .. })
                })
                .count();
            let missing_features = resolved_repos
                .iter()
                .filter(|repo| {
                    matches!(
                        repo.resolution,
                        RepoResolution::AppliedMissingFeatures { .. }
                    )
                })
                .count();
            if non_compliant > 0 || missing_features > 0 {
                parts[0] = format!(
                    "{} applied ({compliant} meeting required features, {non_compliant} missing required features, {missing_features} with omitted required features)",
                    summary.applied
                );
            }
        }
        if summary.unresolved > 0 {
            parts.push(format!("{} unresolved configuration", summary.unresolved));
        }
        parts.push(format!(
            "{} transitional (attaching/updating)",
            summary.transitional
        ));
        parts.push(format!("{} not applied", summary.failed));
        format!(
            "{} in-scope repositories: {}.",
            summary.in_scope,
            parts.join(", ")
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
                RepoResolution::Applied {
                    config_id,
                    config_name,
                    status,
                } => format!(
                    "{} (ID {}): status {} under configuration \"{}\" (ID {}).",
                    repo.full_name,
                    repo.id,
                    status.as_str(),
                    config_name,
                    config_id
                ),
                RepoResolution::AppliedNonCompliant {
                    config_id,
                    config_name,
                    status,
                    not_enabled,
                    not_shown,
                } => {
                    let failing = not_enabled
                        .iter()
                        .map(|(feature, state)| format!("{feature}={}", state.as_str()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    if not_shown.is_empty() {
                        format!(
                            "{} (ID {}): status {} under configuration \"{}\" (ID {}), which does not enable required features: {}.",
                            repo.full_name,
                            repo.id,
                            status.as_str(),
                            config_name,
                            config_id,
                            failing
                        )
                    } else {
                        format!(
                            "{} (ID {}): status {} under configuration \"{}\" (ID {}), which does not enable required features: {}; did not show {}.",
                            repo.full_name,
                            repo.id,
                            status.as_str(),
                            config_name,
                            config_id,
                            failing,
                            not_shown.join(", ")
                        )
                    }
                }
                RepoResolution::AppliedMissingFeatures {
                    config_id,
                    config_name,
                    status,
                    not_shown,
                } => format!(
                    "{} (ID {}): status {} under configuration \"{}\" (ID {}), which did not show required features: {}.",
                    repo.full_name,
                    repo.id,
                    status.as_str(),
                    config_name,
                    config_id,
                    not_shown.join(", ")
                ),
                RepoResolution::Unresolved { config_id, status } => format!(
                    "{} (ID {}): status {} under configuration ID {}, which could not be resolved in the organization's code security configurations.",
                    repo.full_name,
                    repo.id,
                    status.as_str(),
                    config_id
                ),
                RepoResolution::Transitional { config_id, status }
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

    // Order growable items keep-first: failing repositories, then incomplete/transitional
    // repositories, then applied configurations (failing -> incomplete -> passing), and finally
    // passing repositories. Any omitted applied configurations collapse into constant-size
    // `omitted_applied` so offline replay remains exact while failing repository observations
    // are never starved.
    let mut trimmable: Vec<Trimmable> =
        Vec::with_capacity(repo_facts.len() + applied_configurations.len());
    for (index, repo) in resolved_repos.iter().enumerate() {
        if repo.resolution.priority() < 2 {
            trimmable.push(Trimmable::Repo(index));
        }
    }
    for priority in 0..=2u8 {
        for (index, config) in applied_configurations.iter().enumerate() {
            if config_priority(config, required.as_deref()) == priority {
                trimmable.push(Trimmable::AppliedConfig(index));
            }
        }
    }
    for (index, repo) in resolved_repos.iter().enumerate() {
        if repo.resolution.priority() == 2 {
            trimmable.push(Trimmable::Repo(index));
        }
    }

    let waiting_for_setting = required.is_none();
    let keeping = |kept: usize| {
        let mut kept_repo_indices = Vec::new();
        let mut kept_config_flags = vec![false; applied_configurations.len()];
        for &item in &trimmable[..kept] {
            match item {
                Trimmable::Repo(index) => kept_repo_indices.push(index),
                Trimmable::AppliedConfig(index) => kept_config_flags[index] = true,
            }
        }
        kept_repo_indices.sort_unstable();

        let mut kept_configs = Vec::new();
        let mut omitted_configs = Vec::new();
        for (index, config) in applied_configurations.iter().enumerate() {
            if kept_config_flags[index] {
                kept_configs.push(config.clone());
            } else {
                omitted_configs.push(config);
            }
        }
        let omitted_applied = OmittedAppliedConfigurations::from_configs(&omitted_configs);

        let inputs = CodeSecurityInputs {
            complete: true,
            defaults: defaults.clone(),
            attachments: Some(summary),
            applied_configurations: kept_configs,
            omitted_applied,
        };
        let decided = outcome(&inputs, settings);
        let judged = serde_json::to_value(&inputs).unwrap_or_default();

        let mut facts = detail.clone();
        facts.extend(
            kept_repo_indices
                .iter()
                .map(|&index| repo_facts[index].clone()),
        );
        if kept_repo_indices.len() < repo_facts.len() {
            facts.push(left_out(repo_facts.len() - kept_repo_indices.len()));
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
            result = result.undecided_for(
                [REQUIRED_FEATURES.key],
                vec![Observation {
                    key: "setting-missing".to_owned(),
                    label: "Setting not set".to_owned(),
                    detail: format!(
                        "{} is not set (or empty), and the verdict depends on it. Choose at least one required feature on this test's page.",
                        REQUIRED_FEATURES.label
                    ),
                    source: "Open Compliance test settings".to_owned(),
                    observed_at: finished_at,
                }],
            );
        }
        result.with_judged(judged).with_settings(settings.clone())
    };

    let with_resources = |result: CheckResult| {
        portable::without_unfit_resources(workspace, result.with_failing_resources(failing))
    };
    let whole = keeping(trimmable.len());
    if portable::fits(workspace, &whole) {
        return with_resources(whole);
    }
    let smallest = keeping(0);
    if !portable::fits(workspace, &smallest) {
        return export_too_large(workspace, target, settings, started_at, finished_at);
    }
    let (mut fitting, mut over) = (0, trimmable.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    with_resources(if fitting == 0 {
        smallest
    } else {
        keeping(fitting)
    })
}
