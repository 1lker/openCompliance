//! Tailscale device key expiry check (`tailscale.device-key-expiry-enabled@1`), implemented as
//! pure functions of what one run observed.
//!
//! A stored receipt holds every observed device (never the client secret or an access token) and
//! replays offline to the exact same outcome. Recorded checks carry compact judged inputs so
//! portable connector-check exports replay offline and reject tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The OAuth scope the client needs to list devices (`GET /api/v2/tailnet/{tailnet}/devices`).
pub(crate) const DEVICES_PERMISSION: &str = "devices:core:read";

/// Every read-only Tailscale scope requested by `tailscale.device-key-expiry-enabled`.
pub const PERMISSIONS: [&str; 1] = [DEVICES_PERMISSION];

pub const KEY_EXPIRY_RULE_VERSION: &str = "tailscale.device-key-expiry-enabled@1";

pub const KEY_EXPIRY_RULE: RuleIdentity = RuleIdentity {
    id: "tailscale.device-key-expiry-enabled",
    version: KEY_EXPIRY_RULE_VERSION,
    provider: Provider::Tailscale,
    permissions: &PERMISSIONS,
    check_prefix: "tailscale-device-key-expiry",
    record_addressed: true,
    title: "Tailscale user devices keep key expiry on",
    statement: "Every authorized device a person signed in to the tailnet (not tagged, not shared in from another tailnet, and outside the operator's excluded operating systems) must keep key expiry on, so its owner has to sign in again when the node key expires.",
};

pub const RULES: [RuleIdentity; 1] = [KEY_EXPIRY_RULE];

pub const KEY_EXPIRY_CATALOG: CatalogRule = CatalogRule {
    rule: KEY_EXPIRY_RULE,
    resource_scope: "The authorized devices of one tailnet that a person signed in, excluding tagged devices (their identity is the tag and Tailscale turns key expiry off for them), devices shared in from another tailnet, devices waiting for approval, and the operator's excluded operating systems.",
    how_to_fix: "For every device the check lists: open Machines in the Tailscale admin console, open the device's menu and choose Enable key expiry, or tag the device if it is a server. When evidence is insufficient, give the OAuth client the devices:core:read scope and run the check again.",
    versions: &[RuleVersion {
        version: KEY_EXPIRY_RULE_VERSION,
        checks: "Requests a short-lived access token for the OAuth client, reads every device from GET /api/v2/tailnet/{tailnet}/devices, and the keyExpiryDisabled, authorized, isExternal and tags values Tailscale reports for each. Never reads keys, the policy file, or any other endpoint.",
        passes_when: "At least one device is in scope, the device listing completed, and every device in scope has key expiry on.",
        fails_when: "Any device in scope has key expiry turned off.",
        insufficient_when: "The client secret file is unreadable, the OAuth client was refused (401), the client lacks the devices:core:read scope (403), requests were rate limited or failed, no device is in scope, or a device in scope does not report whether key expiry is off.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [KEY_EXPIRY_CATALOG];

pub(crate) const SOURCE: &str = "Tailscale API";
pub(crate) const COLLECTOR_VERSION: &str = "tailscale-collector@1";

/// An operating system as this check compares it: lower case, as Tailscale reports `os`
/// (`linux`, `windows`, `macos`, `ios`, `android`, ...).
fn os_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Tailscale adds operating systems over time, so any short lower-case word is accepted.
fn valid_os(name: &str) -> bool {
    let name = os_name(name);
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Operating systems left out of scope. Starts unset; unset means no exclusions.
pub const EXCLUDED_OPERATING_SYSTEMS: Parameter = Parameter {
    key: "excluded_operating_systems",
    label: "Excluded operating systems",
    description: "Operating systems whose devices are left out of scope, as Tailscale reports them: for example linux, windows, macos, ios, android or tvos.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_os,
    name_hint: "linux, windows, macos, ios, android or tvos",
    ignore_case: true,
};

pub const KEY_EXPIRY_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: KEY_EXPIRY_RULE.id,
    parameters: &[EXCLUDED_OPERATING_SYSTEMS],
};

pub const PARAMETERS: [RuleParameters; 1] = [KEY_EXPIRY_PARAMETERS];

pub const KEY_EXPIRY_JUDGE: Judge = Judge {
    rule_id: KEY_EXPIRY_RULE.id,
    rule_version: KEY_EXPIRY_RULE.version,
    judge: judge_key_expiry,
};

pub const JUDGES: [Judge; 1] = [KEY_EXPIRY_JUDGE];

/// Why the Tailscale device listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleSourceError)]
pub enum SourceError {
    /// The local client secret file on the server could not be read, is not a regular file,
    /// exceeds the bounded size limit, or holds no usable secret. Tailscale was not contacted.
    SecretUnreadable,
    /// Tailscale rejected the OAuth client or its access token (HTTP 401). Distinct from a
    /// missing scope.
    Authentication,
    /// Tailscale returned HTTP 403 because the OAuth client lacks a scope that can list devices.
    PermissionDenied,
    /// Tailscale returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// Kept for receipts of connectors that page; the device listing is one response.
    PaginationGap,
    /// The API was unreachable, timed out, returned HTTP 404 or 5xx, or attempted a redirect.
    Unavailable,
    /// Tailscale returned malformed JSON, an unexpected field type, or a device without an ID.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Normalized operator parameters for `tailscale.device-key-expiry-enabled`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TailscaleKeyExpiryParameters)]
pub struct KeyExpiryParameters {
    pub excluded_operating_systems: Vec<String>,
}

impl KeyExpiryParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            excluded_operating_systems: normalize_operating_systems(
                settings
                    .names(EXCLUDED_OPERATING_SYSTEMS.key)
                    .unwrap_or_default(),
            ),
        }
    }

    /// The check has no required parameter.
    pub fn missing(&self) -> Vec<String> {
        Vec::new()
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        Vec::new()
    }

    pub fn decided(&self) -> bool {
        true
    }
}

fn normalize_operating_systems(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| os_name(&name))
        .filter(|name| valid_os(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One device captured from `GET /api/v2/tailnet/{tailnet}/devices`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TailscaleDevice)]
pub struct Device {
    /// The device's `nodeId`, or its legacy `id` when Tailscale reports no `nodeId`.
    pub id: String,
    /// The MagicDNS name, such as `laptop.example.ts.net`.
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub os: Option<String>,
    /// The sign-in name of the person who added the device.
    #[schema(required = true)]
    pub user: Option<String>,
    pub tags: Vec<String>,
    /// Null when Tailscale did not say whether the device is approved.
    #[schema(required = true)]
    pub authorized: Option<bool>,
    /// Null when Tailscale did not say whether the device is shared in from another tailnet.
    #[schema(required = true)]
    pub external: Option<bool>,
    /// Null when Tailscale did not say whether key expiry is off.
    #[schema(required = true)]
    pub key_expiry_disabled: Option<bool>,
    #[schema(required = true)]
    pub expires: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
}

/// Everything one Tailscale run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TailscaleInputs)]
pub struct Inputs {
    pub scope_id: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: KeyExpiryParameters,
    pub devices: Vec<Device>,
    #[schema(required = true)]
    pub devices_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleOutcome)]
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

/// What `tailscale.device-key-expiry-enabled` established for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleKeyExpiryStanding)]
pub enum KeyExpiryStanding {
    /// In scope, key expiry is on.
    Expires,
    /// In scope, key expiry is turned off.
    ExpiryOff,
    /// In scope, Tailscale did not report whether key expiry is off.
    NotReported,
    /// Tagged, shared in from another tailnet, not approved yet, or an excluded operating system.
    OutOfScope,
}

impl KeyExpiryStanding {
    fn failed(self) -> bool {
        self == Self::ExpiryOff
    }

    fn undecided(self) -> bool {
        self == Self::NotReported
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Expires => Some(Outcome::Passed),
            Self::ExpiryOff => Some(Outcome::Failed),
            Self::NotReported => Some(Outcome::InsufficientEvidence),
            Self::OutOfScope => None,
        }
    }
}

/// Per-device receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TailscaleDeviceResult)]
pub struct DeviceResult {
    pub device_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub os: Option<String>,
    #[schema(required = true)]
    pub user: Option<String>,
    #[schema(required = true)]
    pub expires: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
    pub standing: KeyExpiryStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TailscaleKeyExpiryAssessment)]
pub struct KeyExpiryAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub expiring: u32,
    pub not_expiring: u32,
    pub undecided: u32,
    pub devices: Vec<DeviceResult>,
}

impl KeyExpiryAssessment {
    fn failing_resources(&self) -> Option<Vec<FailingResource>> {
        if self.outcome != Outcome::Failed
            || self.coverage != CoverageState::Complete
            || self.undecided != 0
            || self.not_expiring as usize > FAILING_RESOURCES_MAX
        {
            return None;
        }
        self.devices
            .iter()
            .filter(|device| device.standing.failed())
            .map(|device| {
                // Matched by node ID (or legacy device ID) and named as the evidence names it, never by owner.
                let id = &device.device_id;
                if id.is_empty()
                    || id.len() > 256 - "device/".len()
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return None;
                }
                Some(FailingResource::named_or_id(
                    format!("device/{id}"),
                    device.name.as_deref().or(device.hostname.as_deref()),
                    id,
                ))
            })
            .collect()
    }
}

/// The latest record of each device ID, in ID order.
fn latest_devices_by_id(devices: &[Device]) -> BTreeMap<&str, &Device> {
    let mut latest = BTreeMap::new();
    for device in devices {
        latest.insert(device.id.as_str(), device);
    }
    latest
}

/// Scope of one device: `Err` holds its out-of-scope reason.
fn scope(device: &Device, excluded_operating_systems: &[String]) -> Result<(), String> {
    if device.external == Some(true) {
        return Err("Out of scope: the device is shared in from another tailnet.".to_owned());
    }
    if !device.tags.is_empty() {
        return Err(
            "Out of scope: the device is tagged, so its identity is the tag and not a person."
                .to_owned(),
        );
    }
    if device.authorized == Some(false) {
        return Err("Out of scope: the device is waiting for approval.".to_owned());
    }
    if let Some(os) = device.os.as_deref().map(os_name)
        && excluded_operating_systems.contains(&os)
    {
        return Err(format!(
            "Out of scope: the {os} operating system is excluded in this test's settings."
        ));
    }
    Ok(())
}

/// Evaluates one device in exact standing precedence.
fn standing(device: &Device, excluded_operating_systems: &[String]) -> (KeyExpiryStanding, String) {
    if let Err(reason) = scope(device, excluded_operating_systems) {
        return (KeyExpiryStanding::OutOfScope, reason);
    }
    match device.key_expiry_disabled {
        Some(false) => (
            KeyExpiryStanding::Expires,
            "Key expiry is on: the owner signs in again when the node key expires.".to_owned(),
        ),
        Some(true) => (
            KeyExpiryStanding::ExpiryOff,
            "Key expiry is turned off: the device stays signed in without limit.".to_owned(),
        ),
        None => (
            KeyExpiryStanding::NotReported,
            "Undecided: Tailscale did not report whether key expiry is off.".to_owned(),
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.devices_error {
        coverage = coverage.and(!inputs.devices.is_empty(), coverage_reason(error));
    }
    coverage
}

fn checked_count<T>(items: &[T], predicate: impl Fn(&T) -> bool) -> Option<u32> {
    let mut count = 0u32;
    for item in items {
        if predicate(item) {
            count = count.checked_add(1)?;
        }
    }
    Some(count)
}

pub(crate) fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Tailscale client secret file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable secret."
                .to_owned()
        }
        SourceError::Authentication => {
            "Tailscale rejected the OAuth client ID or secret (HTTP 401).".to_owned()
        }
        SourceError::PermissionDenied => format!(
            "Tailscale denied the device listing because the OAuth client lacks the {DEVICES_PERMISSION} scope."
        ),
        SourceError::RateLimited => {
            "Tailscale rate limited API requests before the device listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Tailscale device listing stopped before all devices were read.".to_owned()
        }
        SourceError::Unavailable => "Tailscale was unavailable while listing devices.".to_owned(),
        SourceError::InvalidResponse => {
            "Tailscale returned a malformed or invalid device listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Tailscale returned a device listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.devices_error
}

pub fn assess(inputs: &Inputs) -> KeyExpiryAssessment {
    let coverage = coverage(inputs);
    let excluded =
        normalize_operating_systems(inputs.parameters.excluded_operating_systems.clone());

    let mut devices: Vec<DeviceResult> = latest_devices_by_id(&inputs.devices)
        .values()
        .map(|device| {
            let (standing, reason) = standing(device, &excluded);
            DeviceResult {
                device_id: device.id.clone(),
                name: device.name.clone(),
                hostname: device.hostname.clone(),
                os: device.os.clone(),
                user: device.user.clone(),
                expires: device.expires,
                last_seen: device.last_seen,
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    devices.sort_by(|a, b| (&a.name, &a.device_id).cmp(&(&b.name, &b.device_id)));

    let counts = (|| {
        let expiring = checked_count(&devices, |d| d.standing == KeyExpiryStanding::Expires)?;
        let not_expiring = checked_count(&devices, |d| d.standing.failed())?;
        let undecided = checked_count(&devices, |d| d.standing.undecided())?;
        let in_scope = expiring.checked_add(not_expiring)?.checked_add(undecided)?;
        Some((in_scope, expiring, not_expiring, undecided))
    })();
    let overflow = counts.is_none();
    let (in_scope, expiring, not_expiring, undecided) =
        counts.unwrap_or((u32::MAX, 0, 0, u32::MAX));

    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Device counts exceeded supported bounds.".to_owned(),
        )
    } else if not_expiring > 0 {
        (
            Outcome::Failed,
            format!("{not_expiring} of {in_scope} devices in scope have key expiry turned off."),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Tailscale device coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No user devices were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} devices in scope do not report whether key expiry is off."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!("All {expiring} devices in scope keep key expiry on."),
        )
    };

    KeyExpiryAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: inputs.parameters.missing(),
        in_scope,
        expiring,
        not_expiring,
        undecided,
        devices,
    }
}

/// Whether the devices:core:read scope was granted during the run.
pub(crate) fn devices_permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.devices_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.devices.is_empty()).then_some(true),
    }
}

fn device_observation(device: &DeviceResult, observed_at: DateTime<Utc>) -> Observation {
    let detail = format!(
        "Hostname {}; OS {}; added by {}; key expiry time {}; last seen {}. {}",
        device.hostname.as_deref().unwrap_or("not reported"),
        device.os.as_deref().unwrap_or("unknown"),
        device.user.as_deref().unwrap_or("not reported"),
        format_when(
            device
                .expires
                .filter(|_| device.standing == KeyExpiryStanding::Expires),
            "none",
        ),
        format_when(device.last_seen, "never"),
        device.reason,
    );
    Observation {
        key: format!("device-{}", device.device_id),
        label: format!(
            "Device {}",
            device
                .name
                .as_deref()
                .or(device.hostname.as_deref())
                .unwrap_or(&device.device_id)
        ),
        detail,
        source: format!("{SOURCE}, device {}", device.device_id),
        observed_at,
    }
}

fn sorted_unique(values: &[String], check: impl Fn(&str) -> bool) -> bool {
    values.iter().all(|v| check(v)) && values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Compact summary of judged inputs for `tailscale.device-key-expiry-enabled@1`, bounded
/// independently of the number of devices so portable check exports replay offline against
/// `excluded_operating_systems`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyExpiryJudged {
    excluded_operating_systems: Vec<String>,
    /// Devices in scope with key expiry on.
    expiring: u32,
    /// Devices in scope with key expiry turned off.
    failing: u32,
    /// Devices in scope that do not report whether key expiry is off.
    undecided: u32,
}

impl KeyExpiryJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let mut judged = Self {
            excluded_operating_systems: normalize_operating_systems(
                inputs.parameters.excluded_operating_systems.clone(),
            ),
            ..Self::default()
        };
        for device in latest_devices_by_id(&inputs.devices).values() {
            if scope(device, &judged.excluded_operating_systems).is_err() {
                continue;
            }
            match device.key_expiry_disabled {
                Some(false) => judged.expiring = judged.expiring.checked_add(1)?,
                Some(true) => judged.failing = judged.failing.checked_add(1)?,
                None => judged.undecided = judged.undecided.checked_add(1)?,
            }
        }
        Some(judged)
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        self.excluded_operating_systems == expected_excluded
            && sorted_unique(&self.excluded_operating_systems, valid_os)
            && self
                .expiring
                .checked_add(self.failing)
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(&self) -> ContractOutcome {
        if self.failing > 0 {
            ContractOutcome::Failed
        } else if self.undecided > 0 || self.expiring == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_key_expiry(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(KEY_EXPIRY_PARAMETERS.parameters) {
        return None;
    }
    let parameters = KeyExpiryParameters::from_settings(&judged.settings);
    let inputs = serde_json::from_value::<KeyExpiryJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_operating_systems))?;
    Some(inputs.outcome())
}

fn error_observations(
    inputs: &Inputs,
    missing_parameters: &[String],
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let mut facts = Vec::new();
    for name in missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.devices_error {
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Tailscale server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /api/v2/tailnet/{{tailnet}}/devices)")
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `tailscale.device-key_expiry-enabled`,
/// trimming per-device observations only when needed so portable exports stay within
/// `portable::MAX_BYTES`.
pub fn key_expiry_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &KeyExpiryAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "devices".to_owned(),
        label: "Devices in scope".to_owned(),
        detail: format!(
            "{} of {} devices in scope keep key expiry on; {} have it turned off, {} undecided. {}",
            assessment.expiring,
            assessment.in_scope,
            assessment.not_expiring,
            assessment.undecided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(error_observations(
        inputs,
        &assessment.missing_parameters,
        finished_at,
    ));
    let judged = KeyExpiryJudged::of(inputs)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
    let blocking_settings: Vec<&'static str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        inputs.parameters.missing_keys()
    } else {
        Vec::new()
    };
    let mut listed: Vec<&DeviceResult> = assessment
        .devices
        .iter()
        .filter(|device| device.outcome.is_some())
        .collect();
    listed.sort_by_key(|device| {
        if device.standing.failed() {
            0
        } else if device.standing == KeyExpiryStanding::Expires {
            2
        } else {
            1
        }
    });
    let failing = assessment.failing_resources();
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
                rule: KEY_EXPIRY_RULE,
                target: Target {
                    id: inputs.scope_id.clone(),
                    name: format!("Tailscale {}", inputs.scope_id),
                },
                run: CollectionRun {
                    requested_scope: vec!["devices".to_owned()],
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
                "Key expiry of {} devices in scope on tailnet {}.",
                assessment.in_scope, inputs.scope_id
            ),
        )
        .with_failing_resources(failing.clone())
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    fit_check(workspace, listed.len(), keeping)
}

fn fit_check(workspace: &str, count: usize, keeping: impl Fn(usize) -> CheckResult) -> CheckResult {
    let whole = keeping(count);
    if count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, count);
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

/// The stored receipt of one Tailscale run: all observed inputs (no token) and the key expiry
/// assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TailscaleReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: KeyExpiryAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: KEY_EXPIRY_RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline from `self.inputs`. Returns `None` for any unrecognized rule
    /// version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == KEY_EXPIRY_RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.assessment.outcome
    }
}
