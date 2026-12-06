//! The Rippling disk encryption rule and the people roster, as pure functions of what one run
//! read. A stored receipt carries every input and the operator parameters the run used, so
//! [`assess`] replays it offline to the outcome the run recorded.
//!
//! Rule text, scopes and parameters come from the audited connector research of 4 Dec 2026.
//! Neither parameter has a stated value there, so an unset one leaves the check undecided.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable,
    },
    hr_roster::{Person, Roster, Status},
};

/// Lists workers: the roster, and the person each device belongs to.
pub const WORKERS_SCOPE: &str = "workers.read";
/// Lists departments, for the department of each person in the roster.
pub const DEPARTMENTS_SCOPE: &str = "departments.read";
/// Lists the devices Rippling IT manages, with their encryption state.
pub const DEVICES_SCOPE: &str = "devices.read";
/// Every scope the connector reads with; each is read-only.
pub const SCOPES: [&str; 3] = [WORKERS_SCOPE, DEPARTMENTS_SCOPE, DEVICES_SCOPE];
/// The scopes the disk encryption check itself needs.
const RULE_SCOPES: [&str; 2] = [DEVICES_SCOPE, WORKERS_SCOPE];

pub const RULE_VERSION: &str = "rippling.device-disk-encryption@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "rippling.device-disk-encryption",
    version: RULE_VERSION,
    provider: Provider::Rippling,
    permissions: &RULE_SCOPES,
    check_prefix: "rippling-disk-encryption",
    record_addressed: true,
    title: "Disk encryption of computers managed through Rippling",
    statement: "Every device Rippling IT manages that is active and on a platform the operator put in scope must report its disk as encrypted (FileVault on macOS, BitLocker on Windows), with a device management sync no older than the operator's window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The devices of one Rippling company that Rippling IT manages.",
    how_to_fix: "Turn on disk encryption for the listed devices through Rippling device management (FileVault on macOS, BitLocker on Windows). When evidence is insufficient, give the API token the devices.read and workers.read scopes, set the platforms in scope and the device management sync window, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists every worker and every device Rippling IT manages, and for each managed, active device on a platform in scope reads whether its disk is encrypted and when it last synced with device management.",
        passes_when: "At least one device is in scope, and every device in scope reports its disk as encrypted and synced with device management within the operator's window.",
        fails_when: "A device in scope reports its disk as not encrypted and has synced with device management within the operator's window.",
        insufficient_when: "The platforms in scope or the sync window is not set, a scope is missing, a worker or device listing could not be read in full, no device is in scope, or a device in scope reports no encryption state or no recent sync.",
    }],
};

pub(crate) const SOURCE: &str = "Rippling REST API";
/// The target every Rippling check names: the one company the deployment's token reads.
pub const TARGET: &str = "rippling";
pub(crate) const COLLECTOR_VERSION: &str = "rippling-collector@1";
/// The device lifecycle state of a device in use.
const ACTIVE_DEVICE: &str = "ACTIVE";

/// The research's parameter names, as a run without them reports.
pub const PLATFORMS_PARAMETER: &str = "inScopePlatforms";
pub const SYNC_WINDOW_PARAMETER: &str = "maxDaysSinceMdmSync";

/// Why a listing did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RipplingSourceError)]
pub enum SourceError {
    /// Rippling refused the token: revoked, expired or unknown.
    Authentication,
    /// The token lacks the scope, or its owner's permission profile cannot see the records.
    ScopeDenied,
    /// The token owner's permission profile hides a field the listing reads: Rippling returned
    /// it empty and named it in `__meta.redacted_fields`.
    FieldsRedacted,
    RateLimited,
    /// A later page failed after earlier pages were read.
    PaginationGap,
    Unavailable,
    InvalidResponse,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::ScopeDenied | SourceError::FieldsRedacted => {
            CoverageReason::MissingPermission
        }
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// A device platform, as the Rippling device schema names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[schema(as = RipplingPlatform)]
pub enum Platform {
    Macos,
    Windows,
    Ios,
    Ipados,
}

impl Platform {
    pub const ALL: [Self; 4] = [Self::Macos, Self::Windows, Self::Ios, Self::Ipados];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "MACOS",
            Self::Windows => "WINDOWS",
            Self::Ios => "IOS",
            Self::Ipados => "IPADOS",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|platform| platform.as_str().eq_ignore_ascii_case(value.trim()))
    }
}

/// The operator parameters of the check, as the deployment settings give them. `None` is a
/// parameter the operator has not set: the research states no value for either.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingParameters)]
pub struct Parameters {
    /// The device platforms in scope.
    #[schema(required = true)]
    pub platforms: Option<Vec<Platform>>,
    /// The most whole days since a device last synced with device management before its
    /// encryption state is too old to decide on.
    #[schema(required = true)]
    pub max_days_since_mdm_sync: Option<u32>,
}

impl Parameters {
    /// The research names of the parameters that are not set.
    pub fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.platforms.is_none() {
            missing.push(PLATFORMS_PARAMETER.to_owned());
        }
        if self.max_days_since_mdm_sync.is_none() {
            missing.push(SYNC_WINDOW_PARAMETER.to_owned());
        }
        missing
    }
}

/// One worker as the listing returned it, with only the fields the roster keeps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingWorker)]
pub struct Worker {
    pub id: String,
    pub status: String,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub end_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub work_email: Option<String>,
    #[schema(required = true)]
    pub manager_id: Option<String>,
    #[schema(required = true)]
    pub department_id: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingDepartment)]
pub struct Department {
    pub id: String,
    pub name: String,
}

/// One device as the listing returned it. No recovery key is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingDevice)]
pub struct Device {
    pub id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub platform: Option<String>,
    #[schema(required = true)]
    pub os_name: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub worker_id: Option<String>,
    #[schema(required = true)]
    pub mdm_provider: Option<String>,
    #[schema(required = true)]
    pub lifecycle_state: Option<String>,
    #[schema(required = true)]
    pub is_managed: Option<bool>,
    #[schema(required = true)]
    pub is_encrypted: Option<bool>,
    #[schema(required = true)]
    pub last_mdm_sync_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_checkin_at: Option<DateTime<Utc>>,
}

/// Everything one run read, and the parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    /// Scopes a listing was refused for.
    pub missing_scopes: Vec<String>,
    pub workers: Vec<Worker>,
    #[schema(required = true)]
    pub workers_error: Option<SourceError>,
    pub departments: Vec<Department>,
    #[schema(required = true)]
    pub departments_error: Option<SourceError>,
    pub devices: Vec<Device>,
    #[schema(required = true)]
    pub devices_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RipplingOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// What the rule established for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RipplingDeviceStanding)]
pub enum Standing {
    /// In scope, encrypted and recently synced.
    Encrypted,
    /// In scope and reports its disk as not encrypted.
    NotEncrypted,
    /// In scope and reports no encryption state.
    EncryptionUnknown,
    /// In scope and last synced with device management longer ago than the window, or never.
    SyncStale,
    /// Rippling did not say whether the device is managed.
    ManagementUnknown,
    /// Rippling did not say whether the device is in use.
    LifecycleUnknown,
    /// Rippling named no platform, or one the check does not know.
    PlatformUnknown,
    /// A parameter the decision needs is not set.
    NotDecided,
    /// Not managed, not active, or on a platform outside the scope.
    OutOfScope,
}

impl Standing {
    fn undecided(self) -> bool {
        matches!(
            self,
            Self::EncryptionUnknown
                | Self::SyncStale
                | Self::ManagementUnknown
                | Self::LifecycleUnknown
                | Self::PlatformUnknown
                | Self::NotDecided
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingDeviceResult)]
pub struct DeviceResult {
    pub device_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub platform: Option<String>,
    /// The work email of the device's worker, from the roster.
    #[schema(required = true)]
    pub worker_email: Option<String>,
    #[schema(required = true)]
    pub last_mdm_sync_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_checkin_at: Option<DateTime<Utc>>,
    pub standing: Standing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Research names of the parameters that are not set.
    pub missing_parameters: Vec<String>,
    /// Devices in scope, and how many of them are encrypted, not encrypted or undecided.
    pub in_scope: u32,
    pub encrypted: u32,
    pub not_encrypted: u32,
    pub undecided: u32,
    /// Every device, in scope or not, by serial number.
    pub devices: Vec<DeviceResult>,
}

/// A value Rippling returned, or `None` when it returned none or only white space.
fn given(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// What the rule establishes for one device. Only what Rippling states excludes a device: not
/// managed, a lifecycle state other than active, or a known platform outside the scope. Both
/// parameters are needed before any device in scope is decided, and a field Rippling left empty
/// leaves the device undecided. A sync older than the window leaves the device undecided even
/// when it reports its disk not encrypted, since that state may be out of date.
fn standing(device: &Device, parameters: &Parameters, observed_at: DateTime<Utc>) -> Standing {
    if device.is_managed == Some(false) {
        return Standing::OutOfScope;
    }
    let lifecycle = given(&device.lifecycle_state);
    if lifecycle.is_some_and(|state| state != ACTIVE_DEVICE) {
        return Standing::OutOfScope;
    }
    let platform = given(&device.platform).and_then(Platform::parse);
    if let (Some(platform), Some(platforms)) = (platform, &parameters.platforms)
        && !platforms.contains(&platform)
    {
        return Standing::OutOfScope;
    }
    let (Some(_), Some(days)) = (&parameters.platforms, parameters.max_days_since_mdm_sync) else {
        return Standing::NotDecided;
    };
    if device.is_managed.is_none() {
        return Standing::ManagementUnknown;
    }
    if lifecycle.is_none() {
        return Standing::LifecycleUnknown;
    }
    if platform.is_none() {
        return Standing::PlatformUnknown;
    }
    let recent = device
        .last_mdm_sync_at
        .is_some_and(|synced| observed_at - synced <= Duration::days(i64::from(days)));
    if !recent {
        return Standing::SyncStale;
    }
    match device.is_encrypted {
        Some(true) => Standing::Encrypted,
        Some(false) => Standing::NotEncrypted,
        None => Standing::EncryptionUnknown,
    }
}

/// One record per ID, the one read last winning: a record a cursor listing served twice, once
/// before and once after it changed, counts once. Ordered by ID.
pub(crate) fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
}

/// The coverage of the check: the device and worker listings it reads.
fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.workers_error {
        coverage = coverage.and(!inputs.workers.is_empty(), coverage_reason(error));
    }
    if let Some(error) = inputs.devices_error {
        coverage = coverage.and(!inputs.devices.is_empty(), coverage_reason(error));
    }
    coverage
}

pub fn assess(inputs: &Inputs) -> Assessment {
    let coverage = coverage(inputs);
    let workers: BTreeMap<&str, &Worker> = latest_by_id(&inputs.workers, |worker| &worker.id)
        .into_iter()
        .map(|worker| (worker.id.as_str(), worker))
        .collect();
    let email = |worker_id: &Option<String>| {
        workers
            .get(worker_id.as_deref()?)
            .and_then(|worker| worker.work_email.clone())
    };
    let mut devices: Vec<DeviceResult> = latest_by_id(&inputs.devices, |device| &device.id)
        .into_iter()
        .map(|device| DeviceResult {
            device_id: device.id.clone(),
            serial_number: device.serial_number.clone(),
            platform: device.platform.clone(),
            worker_email: email(&device.worker_id),
            last_mdm_sync_at: device.last_mdm_sync_at,
            last_checkin_at: device.last_checkin_at,
            standing: standing(device, &inputs.parameters, inputs.observed_at),
        })
        .collect();
    devices.sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));
    let count = |test: fn(Standing) -> bool| -> u32 {
        devices
            .iter()
            .filter(|device| test(device.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let encrypted = count(|standing| standing == Standing::Encrypted);
    let not_encrypted = count(|standing| standing == Standing::NotEncrypted);
    let undecided = count(Standing::undecided);
    let in_scope = encrypted + not_encrypted + undecided;
    let missing_parameters = inputs.parameters.missing();
    let outcome = if !missing_parameters.is_empty() {
        Outcome::InsufficientEvidence
    } else if not_encrypted > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || in_scope == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        encrypted,
        not_encrypted,
        undecided,
        devices,
    }
}

fn status(source: &str) -> Status {
    match source {
        "ACTIVE" => Status::Active,
        "TERMINATED" => Status::Leaver,
        "HIRED" | "ACCEPTED" | "INIT" => Status::NotStarted,
        _ => Status::Other,
    }
}

/// The people roster the run read: complete only when every worker and every department was
/// read in full. A roster read in part lists nobody; the receipt keeps what was read.
pub fn roster(inputs: &Inputs) -> Roster {
    let complete = inputs.workers_error.is_none() && inputs.departments_error.is_none();
    if !complete {
        return Roster {
            as_of: inputs.observed_at,
            complete,
            people: Vec::new(),
        };
    }
    let departments: BTreeMap<&str, &str> =
        latest_by_id(&inputs.departments, |department| &department.id)
            .into_iter()
            .map(|department| (department.id.as_str(), department.name.as_str()))
            .collect();
    let department = |id: &Option<String>| {
        departments
            .get(id.as_deref()?)
            .map(|name| (*name).to_owned())
    };
    let mut people: Vec<Person> = latest_by_id(&inputs.workers, |worker| &worker.id)
        .into_iter()
        .map(|worker| Person {
            id: worker.id.clone(),
            status: status(&worker.status),
            source_status: worker.status.clone(),
            start_date: worker.start_date,
            end_date: worker.end_date,
            work_email: worker.work_email.clone(),
            manager_id: worker.manager_id.clone(),
            department: department(&worker.department_id),
            title: worker.title.clone(),
        })
        .collect();
    people.sort_by(|a, b| (&a.work_email, &a.id).cmp(&(&b.work_email, &b.id)));
    Roster {
        as_of: inputs.observed_at,
        complete,
        people,
    }
}

/// Whether the run's listings were allowed under each scope. A listing that read in full, read
/// anything, or came back with fields hidden was allowed; one Rippling refused for the scope was
/// not; one that stopped before it read anything for another reason says nothing.
pub fn granted(inputs: &Inputs) -> [(&'static str, Option<bool>); 3] {
    let state = |read: bool, error: Option<SourceError>| match error {
        None | Some(SourceError::FieldsRedacted) => Some(true),
        Some(SourceError::ScopeDenied) => Some(false),
        Some(_) => read.then_some(true),
    };
    [
        (
            WORKERS_SCOPE,
            state(!inputs.workers.is_empty(), inputs.workers_error),
        ),
        (
            DEPARTMENTS_SCOPE,
            state(!inputs.departments.is_empty(), inputs.departments_error),
        ),
        (
            DEVICES_SCOPE,
            state(!inputs.devices.is_empty(), inputs.devices_error),
        ),
    ]
}

fn rebuilt_coverage(assessment: &Assessment) -> Coverage {
    let observed_any = assessment.coverage == CoverageState::Partial;
    assessment
        .coverage_reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
}

fn when(value: Option<DateTime<Utc>>) -> String {
    value.map_or_else(
        || "never".to_owned(),
        |value| value.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
}

fn device_detail(device: &DeviceResult) -> String {
    let standing = match device.standing {
        Standing::Encrypted => "Disk encrypted.",
        Standing::NotEncrypted => "Disk not encrypted.",
        Standing::EncryptionUnknown => "Rippling reports no encryption state, so it is undecided.",
        Standing::SyncStale => {
            "The last device management sync is older than the window, so it is undecided."
        }
        Standing::ManagementUnknown => {
            "Rippling does not say whether the device is managed, so it is undecided."
        }
        Standing::LifecycleUnknown => {
            "Rippling does not say whether the device is in use, so it is undecided."
        }
        Standing::PlatformUnknown => {
            "Rippling names no platform the check knows, so it is undecided."
        }
        Standing::NotDecided => "Not decided: a parameter of the check is not set.",
        Standing::OutOfScope => "Out of scope: not managed, not active, or on another platform.",
    };
    format!(
        "Platform {}; worker {}; last device management sync {}; last check-in {}. {standing}",
        device.platform.as_deref().unwrap_or("unknown"),
        device.worker_email.as_deref().unwrap_or("unknown"),
        when(device.last_mdm_sync_at),
        when(device.last_checkin_at),
    )
}

fn device_observation(device: &DeviceResult, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("device-{}", device.device_id),
        label: format!(
            "Device {}",
            device
                .serial_number
                .as_deref()
                .unwrap_or("with no serial number")
        ),
        detail: device_detail(device),
        source: format!("{SOURCE}, device {}", device.device_id),
        observed_at,
    }
}

/// The check the connector contract records for one assessed run in `workspace`. Each device in
/// scope is one observation: devices not encrypted first, then undecided ones, then encrypted
/// ones. When the export of every device would not fit, the most that fit are listed and one
/// more observation counts the rest; the counts and the receipt still hold every device.
pub fn result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "devices".to_owned(),
        label: "Devices in scope".to_owned(),
        detail: format!(
            "{} of {} devices in scope report their disk as encrypted; {} not encrypted, {} undecided.",
            assessment.encrypted,
            assessment.in_scope,
            assessment.not_encrypted,
            assessment.undecided
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(
        assessment
            .missing_parameters
            .iter()
            .map(|name| Observation {
                key: format!("parameter-{name}"),
                label: "Parameter not set".to_owned(),
                detail: format!(
                    "The operator parameter {name} is not set, so the check cannot decide."
                ),
                source: "Deployment settings".to_owned(),
                observed_at: finished_at,
            }),
    );
    facts.extend(inputs.missing_scopes.iter().map(|scope| Observation {
        key: format!("scope-{scope}"),
        label: "Scope not granted".to_owned(),
        detail: format!("Rippling refused the listing that needs {scope}."),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }));
    let mut listed: Vec<&DeviceResult> = assessment
        .devices
        .iter()
        .filter(|device| device.standing != Standing::OutOfScope)
        .collect();
    listed.sort_by_key(|device| match device.standing {
        Standing::NotEncrypted => 0,
        Standing::Encrypted => 2,
        _ => 1,
    });
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|device| device_observation(device, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "devices-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more devices in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: Target {
                    id: TARGET.to_owned(),
                    name: "Rippling".to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["devices".to_owned(), "workers".to_owned()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "Disk encryption of the {} devices in scope that Rippling IT manages.",
                assessment.in_scope
            ),
        )
    };
    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// The stored record of one run: its inputs, what the rule established and the version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RipplingReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline: the outcome its inputs give under the rule version it names.
    /// `None` for a version this release does not know.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }
}
