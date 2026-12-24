//! The Rippling disk encryption rule and the people roster, as pure functions of what one run
//! read. A stored receipt carries every input and the operator parameters the run used, and each
//! recorded check carries its operator settings and judged inputs, so both [`Receipt::replay`] and
//! connector-check replay reproduce the verdict offline.
//!
//! Rule text, scopes and parameters come from the audited connector research of 4 Dec 2026.
//! Neither parameter has a stated value there, so an unset one leaves the check undecided.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use open_compliance_connectors::device_roster;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    hr_roster::{Person, Roster, Status},
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// Lists workers: the roster, and the person each device belongs to.
pub(crate) const WORKERS_SCOPE: &str = "workers.read";
/// Lists departments, for the department of each person in the roster.
pub(crate) const DEPARTMENTS_SCOPE: &str = "departments.read";
/// Lists the devices Rippling IT manages, with their encryption state.
pub(crate) const DEVICES_SCOPE: &str = "devices.read";
/// Every scope the connector reads with; each is read-only.
pub const SCOPES: [&str; 3] = [WORKERS_SCOPE, DEPARTMENTS_SCOPE, DEVICES_SCOPE];
/// The scopes the disk encryption check itself needs.
const RULE_SCOPES: [&str; 2] = [DEVICES_SCOPE, WORKERS_SCOPE];

/// The current version of the disk encryption rule: the platforms in scope and device management
/// sync window are test settings the record carries with what the rule judged, so replay judges
/// the record again with the recorded settings, never the live ones.
pub const RULE_VERSION: &str = "rippling.device-disk-encryption@2";
/// The first version of the disk encryption rule, whose records carry neither test settings nor
/// judged inputs. Its records still replay and export as they were recorded.
pub const RULE_V1_VERSION: &str = "rippling.device-disk-encryption@1";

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

/// The first version of the disk encryption rule, kept for exporting and replaying earlier
/// records.
pub const RULE_V1: RuleIdentity = RuleIdentity {
    version: RULE_V1_VERSION,
    ..RULE
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The devices of one Rippling company that Rippling IT manages.",
    how_to_fix: "Turn on disk encryption for the listed devices through Rippling device management (FileVault on macOS, BitLocker on Windows). Where a device's last contact is dated in the future, check the clock of the server that runs Open Compliance first, then the device's own clock, and let the device report again. When evidence is insufficient, give the API token the devices.read and workers.read scopes, set Platforms in scope and Device management sync window in this test's Settings section, and run the check again.",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Lists every worker and every device Rippling IT manages, and for each managed, active device on a platform in scope reads whether its disk is encrypted and when it last synced with device management. The record carries the platforms in scope and sync window the run judged with.",
            passes_when: "At least one device is in scope, and every device in scope reports its disk as encrypted and synced with device management within the operator's window.",
            fails_when: "A device in scope reports its disk as not encrypted and has synced with device management within the operator's window.",
            insufficient_when: "The platforms in scope or the sync window is not set, a scope is missing, a worker or device listing could not be read in full, no device is in scope, or a device in scope reports no encryption state, no recent sync, or a sync dated in the future.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: RULE_V1_VERSION,
            checks: "Lists every worker and every device Rippling IT manages, and for each managed, active device on a platform in scope reads whether its disk is encrypted and when it last synced with device management.",
            passes_when: "At least one device is in scope, and every device in scope reports its disk as encrypted and synced with device management within the operator's window.",
            fails_when: "A device in scope reports its disk as not encrypted and has synced with device management within the operator's window.",
            insufficient_when: "The platforms in scope or the sync window is not set, a scope is missing, a worker or device listing could not be read in full, no device is in scope, or a device in scope reports no encryption state or no recent sync.",
            ..RuleVersion::BASE
        },
    ],
};

pub(crate) const SOURCE: &str = "Rippling REST API";
/// The target every Rippling check names: the one company the deployment's token reads.
pub const TARGET: &str = "rippling";
pub(crate) const COLLECTOR_VERSION: &str = "rippling-collector@1";
/// The device lifecycle state of a device in use.
const ACTIVE_DEVICE: &str = "ACTIVE";

/// The research's parameter names, as a run without them reports.
pub(crate) const PLATFORMS_PARAMETER: &str = "inScopePlatforms";
pub(crate) const SYNC_WINDOW_PARAMETER: &str = "maxDaysSinceMdmSync";

fn valid_platform(name: &str) -> bool {
    Platform::parse(name).is_some()
}

/// The device platforms the check judges. Specific to the organisation, so it has no default.
pub const PLATFORMS_IN_SCOPE: Parameter = Parameter {
    key: "in_scope_platforms",
    label: "Platforms in scope",
    description: "Device platforms Rippling IT manages that this test judges: any of MACOS, WINDOWS, IOS or IPADOS.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_platform,
    name_hint: "MACOS, WINDOWS, IOS or IPADOS",
    ignore_case: true,
};

/// The most whole days since a device last synced with device management before its encryption
/// state is too old to decide on. No published source states a default, so it starts unset.
pub const MAX_DAYS_SINCE_MDM_SYNC: Parameter = Parameter {
    key: "max_days_since_mdm_sync",
    label: "Device management sync window",
    description: "The most whole days since a device last synced with device management before its encryption state is too old to decide on.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// The settings of the device disk encryption rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[PLATFORMS_IN_SCOPE, MAX_DAYS_SINCE_MDM_SYNC],
};

/// The rule version whose records replay judges again with their recorded settings. The first
/// version has no judge: its records carry no settings and no judged inputs.
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_devices,
};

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
    /// A Rippling response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::ScopeDenied | SourceError::FieldsRedacted => {
            CoverageReason::MissingPermission
        }
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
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

/// The operator parameters of the check, as the test's settings give them. `None` is a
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
    /// Reads the parameters from the test settings resolved for [`PARAMETERS`].
    pub fn from_settings(settings: &Settings) -> Self {
        let platforms = settings.names(PLATFORMS_IN_SCOPE.key).map(|names| {
            let mut list: Vec<Platform> = names
                .iter()
                .filter_map(|name| Platform::parse(name))
                .collect();
            list.sort_unstable();
            list.dedup();
            list
        });
        let max_days_since_mdm_sync = settings.days(MAX_DAYS_SINCE_MDM_SYNC.key).map(u32::from);
        Self {
            platforms,
            max_days_since_mdm_sync,
        }
    }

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

    /// The test setting keys of the parameters that are not set.
    pub fn missing_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.platforms.is_none() {
            missing.push(PLATFORMS_IN_SCOPE.key);
        }
        if self.max_days_since_mdm_sync.is_none() {
            missing.push(MAX_DAYS_SINCE_MDM_SYNC.key);
        }
        missing
    }

    /// Whether both parameters are set and at least one platform is in scope, so a run can decide
    /// devices and count toward connector coverage.
    pub fn decided(&self) -> bool {
        self.platforms
            .as_deref()
            .is_some_and(|platforms| !platforms.is_empty())
            && self.max_days_since_mdm_sync.is_some()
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
    /// In scope and last synced with device management longer ago than the window, in the future, or
    /// never.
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
    let recent = known_sync(device, observed_at)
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

/// When a device last synced; `None` when Rippling reported no time or one in the future.
fn known_sync(device: &Device, observed_at: DateTime<Utc>) -> Option<DateTime<Utc>> {
    device
        .last_mdm_sync_at
        .filter(|synced| !device_roster::is_future_contact(*synced, observed_at))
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
    let mut coverage = coverage(inputs);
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
    let in_scope = encrypted
        .saturating_add(not_encrypted)
        .saturating_add(undecided);
    let missing_parameters = inputs.parameters.missing();
    if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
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
            sources: Vec::new(),
            conflicts: Vec::new(),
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
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        })
        .collect();
    people.sort_by(|a, b| (&a.work_email, &a.id).cmp(&(&b.work_email, &b.id)));
    Roster {
        as_of: inputs.observed_at,
        complete,
        people,
        sources: Vec::new(),
        conflicts: Vec::new(),
    }
}

/// The device roster the run read: every managed, active device Rippling IT listed, complete only
/// when the device listing read in full and stated management and lifecycle for every device not
/// already excluded as unmanaged or inactive. A roster read in part lists no devices; the receipt
/// keeps what was read.
pub fn device_roster(inputs: &Inputs) -> device_roster::Roster {
    let incomplete = || device_roster::Roster {
        as_of: inputs.observed_at,
        complete: false,
        devices: Vec::new(),
    };
    if inputs.devices_error.is_some() {
        return incomplete();
    }
    let mut devices = Vec::new();
    for device in latest_by_id(&inputs.devices, |device| &device.id) {
        if device.is_managed == Some(false) {
            continue;
        }
        let lifecycle = given(&device.lifecycle_state);
        if lifecycle.is_some_and(|state| !state.eq_ignore_ascii_case(ACTIVE_DEVICE)) {
            continue;
        }
        if device.is_managed.is_none() || lifecycle.is_none() {
            return incomplete();
        }
        let platform = match device.platform.as_deref() {
            Some(value) => device_roster::Platform::parse(value),
            None => device_roster::Platform::Other,
        };
        devices.push(device_roster::Device {
            id: device.id.clone(),
            serial_number: given(&device.serial_number).map(str::to_owned),
            hostname: None,
            entra_device_id: None,
            platform,
            source_platform: device.platform.clone(),
        });
    }
    devices.sort_by(|a, b| a.id.cmp(&b.id));
    device_roster::Roster {
        as_of: inputs.observed_at,
        complete: true,
        devices,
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

fn device_detail(device: &DeviceResult) -> String {
    let standing = match device.standing {
        Standing::Encrypted => "Disk encrypted.",
        Standing::NotEncrypted => "Disk not encrypted.",
        Standing::EncryptionUnknown => "Rippling reports no encryption state, so it is undecided.",
        Standing::SyncStale => {
            "The last device management sync is missing, older than the window, or dated in the future, so it is undecided."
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
        format_when(device.last_mdm_sync_at, "never"),
        format_when(device.last_checkin_at, "never"),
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

/// Devices on one known platform that neither management nor lifecycle excludes, summarized so
/// every exported check stays within its size limit while replaying to the exact verdict for any
/// recorded sync window and platforms list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlatformInputs {
    /// Managed, active devices reporting encrypted with a sync time, and the oldest sync among
    /// them (all are recent iff the oldest is within the window).
    encrypted: u32,
    oldest_encrypted_sync_at: Option<DateTime<Utc>>,
    /// Managed, active devices reporting not encrypted with a sync time, and the newest sync
    /// among them (at least one fails iff the newest is within the window; otherwise all are
    /// stale and undecided).
    not_encrypted: u32,
    newest_not_encrypted_sync_at: Option<DateTime<Utc>>,
    /// Devices on this platform that are always undecided when the platform is in scope:
    /// unreported management, unreported lifecycle, unreported encryption state, a sync in
    /// the future, or never synced.
    undecided: u32,
}

/// What the disk encryption rule judged, in the shape replay judges again with the recorded
/// settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceInputs {
    /// Non-excluded devices with no known platform; always undecided once parameters are set.
    unknown_platform: u32,
    platforms: BTreeMap<Platform, PlatformInputs>,
}

impl DeviceInputs {
    fn of(inputs: &Inputs) -> Self {
        let mut judged = Self::default();
        for device in latest_by_id(&inputs.devices, |device| &device.id) {
            if device.is_managed == Some(false) {
                continue;
            }
            let lifecycle = given(&device.lifecycle_state);
            if lifecycle.is_some_and(|state| state != ACTIVE_DEVICE) {
                continue;
            }
            let Some(platform) = given(&device.platform).and_then(Platform::parse) else {
                judged.unknown_platform = judged.unknown_platform.saturating_add(1);
                continue;
            };
            let entry = judged.platforms.entry(platform).or_default();
            if device.is_managed.is_none() || lifecycle.is_none() {
                entry.undecided = entry.undecided.saturating_add(1);
                continue;
            }
            let Some(synced) = known_sync(device, inputs.observed_at) else {
                entry.undecided = entry.undecided.saturating_add(1);
                continue;
            };
            match device.is_encrypted {
                Some(true) => {
                    entry.encrypted = entry.encrypted.saturating_add(1);
                    entry.oldest_encrypted_sync_at = Some(
                        entry
                            .oldest_encrypted_sync_at
                            .map_or(synced, |oldest| oldest.min(synced)),
                    );
                }
                Some(false) => {
                    entry.not_encrypted = entry.not_encrypted.saturating_add(1);
                    entry.newest_not_encrypted_sync_at = Some(
                        entry
                            .newest_not_encrypted_sync_at
                            .map_or(synced, |newest| newest.max(synced)),
                    );
                }
                None => {
                    entry.undecided = entry.undecided.saturating_add(1);
                }
            }
        }
        judged
    }

    /// Whether one device listing could give these inputs: timestamps match counts, every listed
    /// platform has at least one device, and every device can be counted together without overflow.
    fn consistent(&self) -> bool {
        let mut total = Some(self.unknown_platform);
        for entry in self.platforms.values() {
            if (entry.encrypted > 0) != entry.oldest_encrypted_sync_at.is_some()
                || (entry.not_encrypted > 0) != entry.newest_not_encrypted_sync_at.is_some()
                || (entry.encrypted == 0 && entry.not_encrypted == 0 && entry.undecided == 0)
            {
                return false;
            }
            total = total
                .and_then(|count| count.checked_add(entry.encrypted))
                .and_then(|count| count.checked_add(entry.not_encrypted))
                .and_then(|count| count.checked_add(entry.undecided));
        }
        total.is_some()
    }

    fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let (Some(platforms), Some(days)) =
            (&parameters.platforms, parameters.max_days_since_mdm_sync)
        else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let mut has_in_scope = self.unknown_platform > 0;
        let mut has_undecided = self.unknown_platform > 0;
        let mut has_not_encrypted = false;
        for (platform, entry) in &self.platforms {
            if !platforms.contains(platform) {
                continue;
            }
            has_in_scope = true;
            if entry.undecided > 0 {
                has_undecided = true;
            }
            if let Some(newest) = entry.newest_not_encrypted_sync_at {
                if observed_at - newest <= window {
                    has_not_encrypted = true;
                } else {
                    has_undecided = true;
                }
            }
            if let Some(oldest) = entry.oldest_encrypted_sync_at
                && observed_at - oldest > window
            {
                has_undecided = true;
            }
        }
        Some(if has_not_encrypted {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_devices(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceInputs>(judged.judged.clone())
        .ok()
        .filter(DeviceInputs::consistent)?;
    inputs.outcome(
        &Parameters::from_settings(&judged.settings),
        judged.finished_at,
    )
}

/// The check the connector contract records for one assessed run in `workspace`, recording
/// `settings` and what the rule judged so replay reproduces the verdict from them. Each device in
/// scope is one observation: devices not encrypted first, then undecided ones, then encrypted
/// ones. When the export of every device would not fit, the most that fit are listed and one
/// more observation counts the rest; the counts and the receipt still hold every device.
pub fn result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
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
                    "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
                ),
                source: "Open Compliance test settings".to_owned(),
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
    if [inputs.workers_error, inputs.devices_error].contains(&Some(SourceError::ResponseTooLarge)) {
        facts.push(Observation {
            key: "response-too-large".to_owned(),
            label: "Response exceeded size limit".to_owned(),
            detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    let judged = serde_json::to_value(DeviceInputs::of(inputs)).unwrap_or_default();
    let blocking_settings = inputs.parameters.missing_keys();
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
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "Disk encryption of the {} devices in scope that Rippling IT manages.",
                assessment.in_scope
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    let finish = |result| {
        if assessment.coverage != CoverageState::Complete || assessment.undecided != 0 {
            return result;
        }
        let failures = listed
            .iter()
            .filter(|device| device.standing == Standing::NotEncrypted)
            .map(|device| (device.device_id.as_str(), device.serial_number.as_deref()));
        crate::with_failures(workspace, result, "device", failures)
    };
    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return finish(whole);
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
    finish(keeping(fitting))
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
        (self.rule_version == RULE_VERSION || self.rule_version == RULE_V1_VERSION)
            .then(|| assess(&self.inputs).outcome)
    }
}
