//! The device roster of a device manager or HR IT system, in one shape for every device connector
//! and every endpoint security test that joins managed computers with EDR or protection tools.
//!
//! A roster read in part is never a roster: [`Roster::complete`] is false whenever a listing
//! stopped early, failed a page, redacted required fields, or lacked permission, and a test that
//! reads such a roster records insufficient evidence instead of deciding on the devices it
//! happened to see.
//!
//! Each device connector records the roster of every run with [`record`] (or [`record_incomplete`]
//! to mark an existing healthy roster incomplete without discarding its stored devices), and a
//! test of another connector reads the composed active fleet with [`latest`], so it never reads a
//! device manager directly and split-MDM fleets are evaluated together.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::connector_contract::Provider;

/// How far a device's reported time may lie after the time a run read it before it is too far
/// ahead to say when the device last reported.
pub const MAX_CLOCK_SKEW: Duration = Duration::minutes(2);

/// Why a device whose last contact lies in the future stays undecided.
pub const FUTURE_CONTACT_REASON: &str = "Undecided: the last contact reported for this device is dated in the future, so it does not say when the device last reported.";

/// Whether a device's last contact is dated after `observed_at` by more than [`MAX_CLOCK_SKEW`].
/// Such a date is unknown, never recent.
pub fn is_future_contact(last_contact: DateTime<Utc>, observed_at: DateTime<Utc>) -> bool {
    last_contact.signed_duration_since(observed_at) > MAX_CLOCK_SKEW
}

/// Whether a device reported within the operator's window of `days`, so what it reported still
/// stands. Never for an unset window, a device that never reported, or a contact in the future.
pub fn reported_within(
    last_contact: Option<DateTime<Utc>>,
    observed_at: DateTime<Utc>,
    days: Option<u32>,
) -> bool {
    let (Some(contact), Some(days)) = (last_contact, days) else {
        return false;
    };
    !is_future_contact(contact, observed_at)
        && observed_at - contact <= Duration::days(i64::from(days))
}

/// Whether a device last reported before the operator's window of `days` began, so that what it
/// reported is known but too old to count. Not for an unset window or an unknown date.
pub fn reported_before(
    last_contact: Option<DateTime<Utc>>,
    observed_at: DateTime<Utc>,
    days: Option<u32>,
) -> bool {
    let (Some(contact), Some(days)) = (last_contact, days) else {
        return false;
    };
    observed_at - contact > Duration::days(i64::from(days))
}

/// What firmware states in place of a serial number nobody set, in lowercase.
const PLACEHOLDER_SERIALS: [&str; 15] = [
    "none",
    "n/a",
    "na",
    "not available",
    "not specified",
    "not applicable",
    "invalid",
    "unknown",
    "default string",
    "system serial number",
    "chassis serial number",
    "to be filled by o.e.m.",
    "123456789",
    "0123456789",
    "1234567890",
];

/// The hardware serial number that identifies one machine, or `None` for a blank and for what
/// firmware states on many machines: a known placeholder, or one character repeated, such as `0`.
pub fn real_serial(text: &str) -> Option<&str> {
    let text = text.trim();
    let mut characters = text.chars();
    let first = characters.next()?;
    let repeated = characters.all(|character| character == first);
    let lower = text.to_ascii_lowercase();
    (!repeated && !PLACEHOLDER_SERIALS.contains(&lower.as_str())).then_some(text)
}

/// Joins two statements about one setting of one device: one that says it is off wins.
pub fn stricter(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a && b),
        (a, b) => a.or(b),
    }
}

/// The operating system platform of a managed device, mapped into one common vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeviceRosterPlatform)]
pub enum Platform {
    Macos,
    Windows,
    Linux,
    Ios,
    Ipados,
    Android,
    Chromeos,
    /// Unmapped or missing platform; EDR computer checks treat this as undecided rather than skipping.
    Other,
}

impl Platform {
    /// Parses common device-manager platform strings (Rippling, Intune, Jamf Pro, Kandji, Fleet).
    pub fn parse(value: &str) -> Self {
        let normalized = value.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Self::Other;
        }
        let mut parts = normalized
            .split([' ', '-', '_', '/', '.'])
            .filter(|part| !part.is_empty());
        let head = parts.next().unwrap_or("");
        let second = parts.next().unwrap_or("");
        let alpha = head.trim_end_matches(|ch: char| ch.is_ascii_digit());
        if head.starts_with("ipad") {
            return Self::Ipados;
        }
        if head.starts_with("iphone") {
            return Self::Ios;
        }
        if head.starts_with("android") {
            return Self::Android;
        }
        if head.starts_with("windows") {
            return Self::Windows;
        }
        if (head, second) == ("chrome", "os") {
            return Self::Chromeos;
        }
        if (head, second) == ("os", "x") {
            return Self::Macos;
        }
        if (head, second) == ("red", "hat") {
            return Self::Linux;
        }
        match alpha {
            "ios" => Self::Ios,
            "chromeos" => Self::Chromeos,
            "macos" | "mac" | "darwin" | "osx" => Self::Macos,
            "win" | "winnt" | "winxp" | "winos" | "winrt" | "winpe" => Self::Windows,
            "linux" | "ubuntu" | "rhel" | "redhat" | "debian" | "fedora" | "centos" | "alpine"
            | "suse" | "opensuse" => Self::Linux,
            _ => Self::Other,
        }
    }

    /// Managed desktop/laptop computer platforms in scope for endpoint EDR sensor coverage.
    pub fn is_computer(self) -> bool {
        matches!(self, Self::Macos | Self::Windows | Self::Linux)
    }

    /// Explicitly non-computer mobile/browser-OS platforms out of scope for desktop EDR coverage.
    pub fn is_non_computer(self) -> bool {
        matches!(
            self,
            Self::Ios | Self::Ipados | Self::Android | Self::Chromeos
        )
    }
}

/// One managed, active device of the roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeviceRosterDevice)]
pub struct Device {
    /// The device connector's own immutable ID for the device.
    pub id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    /// Microsoft Entra device ID (`aadDeviceId`), populated where known (e.g., Intune).
    #[schema(required = true)]
    pub entra_device_id: Option<String>,
    pub platform: Platform,
    /// Exact platform label reported by the device connector, if any.
    #[schema(required = true)]
    pub source_platform: Option<String>,
}

/// Every managed, active device of one device connector as one run read them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeviceRoster)]
pub struct Roster {
    pub as_of: DateTime<Utc>,
    /// False whenever the device listing stopped early, failed a page, redacted required fields,
    /// or lacked permission. An incomplete roster never decides any test.
    pub complete: bool,
    /// Managed active devices, sorted deterministically by `id`. Empty when `!complete` in every roster
    /// a test reads; the stored row keeps those of the last complete read.
    pub devices: Vec<Device>,
}

impl Roster {
    /// Managed desktop/laptop computers when the roster was read in full. `None` when the roster
    /// is incomplete so no caller can decide on a partial listing.
    pub fn computers(&self) -> Option<Vec<&Device>> {
        if !self.complete {
            return None;
        }
        Some(
            self.devices
                .iter()
                .filter(|device| device.platform.is_computer())
                .collect(),
        )
    }
}

/// A device roster recorded by one or more active device connectors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RecordedDeviceRoster)]
pub struct Recorded {
    pub provider: Provider,
    /// All contributing providers in deterministic `provider.as_str()` order when 2+ active
    /// MDMs contributed. Empty (and omitted on serialize) for single-MDM rosters and legacy
    /// single-MDM receipts so single-MDM JSON stays byte-for-byte identical to main.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<Provider>,
    /// Contributing providers whose latest roster was incomplete, in deterministic
    /// `provider.as_str()` order. Empty (and omitted on serialize) when complete or in legacy
    /// single-MDM receipts (where `!roster.complete` implies `[provider]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete_providers: Vec<Provider>,
    /// Whether the roster was read in full but too long ago for a test to rely on
    /// ([`latest_for_checks`]). `incomplete_providers` then names the sources read too long ago.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outdated: bool,
    pub roster: Roster,
}

impl Recorded {
    /// Constructs a single-MDM recorded roster with legacy-compatible empty provenance lists.
    pub fn single(provider: Provider, roster: Roster) -> Self {
        Self {
            provider,
            providers: Vec::new(),
            incomplete_providers: Vec::new(),
            outdated: false,
            roster,
        }
    }

    /// Why this roster decides nothing, as the start of a sentence the connector finishes with
    /// what it could not judge.
    pub fn shortfall(&self) -> String {
        let all = self.source_label();
        let missing = self
            .incomplete_source_label()
            .unwrap_or_else(|| all.clone());
        let state = if self.outdated {
            format!("is more than {} days old", crate::roster_age::MAX_AGE_DAYS)
        } else {
            "is incomplete".to_owned()
        };
        if missing == all {
            format!("The latest device roster from {missing} {state}")
        } else {
            format!(
                "The latest device roster from {missing} {state} (active device connectors: {all})"
            )
        }
    }

    /// All contributing device connectors in canonical `provider.as_str()` order.
    pub fn providers(&self) -> Vec<Provider> {
        if self.providers.is_empty() {
            vec![self.provider]
        } else {
            self.providers.clone()
        }
    }

    /// Contributing device connectors whose latest roster was incomplete, in canonical
    /// `provider.as_str()` order.
    pub fn incomplete_providers(&self) -> Vec<Provider> {
        if !self.incomplete_providers.is_empty() {
            self.incomplete_providers.clone()
        } else if !self.roster.complete {
            vec![self.provider]
        } else {
            Vec::new()
        }
    }

    /// Operator-facing label naming every contributing device connector.
    pub fn source_label(&self) -> String {
        self.providers()
            .into_iter()
            .map(source_name)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Operator-facing label naming every incomplete contributing device connector, or `None` when
    /// the roster is complete.
    pub fn incomplete_source_label(&self) -> Option<String> {
        let incomplete = self.incomplete_providers();
        (!incomplete.is_empty()).then(|| {
            incomplete
                .into_iter()
                .map(source_name)
                .collect::<Vec<_>>()
                .join(", ")
        })
    }
}

/// Normalizes a device serial number for exact matching across device managers and EDR tools.
pub fn normalize_serial(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_uppercase())
}

/// Normalizes a hostname or DNS name for exact matching: trims whitespace and trailing DNS root
/// dots, lowercases ASCII, and preserves full domain qualification without fuzzy shortening.
pub fn normalize_hostname(value: &str) -> Option<String> {
    let trimmed = value.trim_end_matches(|ch: char| ch == '.' || ch.is_whitespace());
    let trimmed = trimmed.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
}

/// Normalizes a Microsoft Entra device ID (`aadDeviceId`) for exact case-insensitive matching.
pub fn normalize_entra_device_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
}

/// The device connector a roster came from, as operators name it.
pub fn source_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Rippling => "Rippling",
        Provider::Intune => "Microsoft Intune",
        Provider::JamfPro => "Jamf Pro",
        Provider::Kandji => "Kandji (Iru)",
        Provider::Jumpcloud => "JumpCloud",
        Provider::Fleet => "Fleet",
        other => other.as_str(),
    }
}

/// Whether `provider` writes managed-device rows to the shared `device_rosters` table.
pub fn is_provider(provider: Provider) -> bool {
    matches!(
        provider,
        Provider::Rippling
            | Provider::Intune
            | Provider::JamfPro
            | Provider::Kandji
            | Provider::Jumpcloud
            | Provider::Fleet
    )
}

/// Acquires a transaction-scoped exclusive advisory lock for `(workspace, provider)` so
/// disconnect and run persistence serialize even before any `connector_inventory` row exists.
pub async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('device-roster'::text, $1::text, $2::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Acquires [`lock`] for `(workspace, provider)` first, then checks that `provider` is still
/// connected and unchanged since `fence` (holding any `connector_inventory` row `FOR SHARE`).
///
/// Every environment-configured MDM run's commit transaction calls this first — before
/// `lock_claim` — so first-ever disconnect and run commit serialize, disconnect plus reconnect
/// invalidates the pre-disconnect run, and all transactions obey one canonical lock order.
pub async fn lock_connected_since(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    fence: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    lock(&mut *connection, workspace, provider).await?;
    crate::connector_inventory::connected_since(connection, workspace, provider, fence).await
}

/// A complete roster as it is stored: its devices sorted deterministically by `id`.
fn stored_roster(roster: &Roster) -> Roster {
    let mut devices = roster.devices.clone();
    devices.sort_by(|a, b| a.id.cmp(&b.id));
    Roster {
        as_of: roster.as_of,
        complete: true,
        devices,
    }
}

/// Records `roster` as the latest one `provider` read for `workspace`, in the caller's
/// transaction. A complete one replaces an earlier one; one read in part only marks the earlier one
/// incomplete ([`record_incomplete`]). Neither replaces a roster read later. The roster is stored with
/// no device posture.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &Roster,
) -> Result<(), sqlx::Error> {
    record_with_postures(connection, workspace, provider, roster, &[]).await
}

/// [`record`], with what the device connector reported about each device's security settings and
/// assigned user. Only the postures of the roster's devices are kept, and a roster read in part
/// leaves the stored devices and postures as they were, so a failed read does not make the people
/// they belong to look like people without a managed computer. A user's email is stored only as [`owner_digest`], so the stored roster names nobody;
/// the People register finds a person's devices by the digest of their email.
pub async fn record_with_postures(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &Roster,
    postures: &[DevicePosture],
) -> Result<(), sqlx::Error> {
    if !roster.complete {
        return record_incomplete(connection, workspace, provider, roster.as_of).await;
    }
    let stored = stored_roster(roster);
    let stored_postures = stored_postures(&stored, postures);
    sqlx::query(
        "INSERT INTO device_rosters (workspace_id, provider, as_of, complete, roster, postures)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of, complete = EXCLUDED.complete, roster = EXCLUDED.roster,
             postures = EXCLUDED.postures
         WHERE device_rosters.as_of <= EXCLUDED.as_of",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(stored.as_of)
    .bind(stored.complete)
    .bind(Json(stored))
    .bind(Json(stored_postures))
    .execute(&mut *connection)
    .await?;
    crate::asset_inventory::reconcile_devices(connection, workspace, provider, roster).await?;
    Ok(())
}

/// A security setting beside disk encryption that some device managers state about a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeviceSetting)]
pub enum Setting {
    ScreenLock,
    Firewall,
    Antivirus,
}

/// What a device connector reported about one device of its roster: its assigned user and whether
/// its disk is encrypted, as the connector's own disk encryption check decides it for the device.
/// `disk_encrypted` is `None` when that check does not decide the device (not seen within the
/// operator's window, out of scope, or not reported), and `None` never counts as met. The same holds
/// for `screen_lock`, `firewall` and `antivirus`: `None` unless the connector states them for a
/// device that reported within the window ([`reported_within`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevicePosture {
    /// The device connector's own ID for the device, as in [`Device::id`].
    pub device_id: String,
    /// The email of the user the device manager assigns the device to.
    pub user_email: Option<String>,
    pub disk_encrypted: Option<bool>,
    /// Whether the device locks itself after inactivity and asks for a password as its manager
    /// requires. One that locks later than required is not met.
    pub screen_lock: Option<bool>,
    pub firewall: Option<bool>,
    /// Whether an antivirus is in place as required. One that is installed but out of date is not met.
    pub antivirus: Option<bool>,
    /// The settings this device manager is able to state for the device's platform, whether or not
    /// it did. The device is judged on these and its disk encryption.
    pub reportable: Vec<Setting>,
    /// The settings left `None` because the device reported them before the operator's window.
    pub outdated: Vec<Setting>,
    /// The settings left `None` only because the connector's tests miss a setting an operator has to
    /// fill in, such as how recent a report must be.
    pub needs_setup: Vec<Setting>,
    /// The settings left `None` because the settings of the connector's tests leave this device out,
    /// such as an excluded computer group.
    pub left_out: Vec<Setting>,
    pub os_version: Option<String>,
    /// When the device last checked in with the device manager.
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// One device's posture as `device_rosters.postures` stores it: the assigned user's email only as
/// its [`owner_digest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredPosture {
    pub device_id: String,
    pub owner_digest: Option<String>,
    pub disk_encrypted: Option<bool>,
    /// Absent from postures stored before the device connectors read these three, so not reported.
    #[serde(default)]
    pub screen_lock: Option<bool>,
    #[serde(default)]
    pub firewall: Option<bool>,
    #[serde(default)]
    pub antivirus: Option<bool>,
    /// [`DevicePosture::reportable`]. Empty for a posture stored before the connectors read the
    /// three settings, which is judged on its disk encryption until the next read.
    #[serde(default)]
    pub reportable: Vec<Setting>,
    /// [`DevicePosture::outdated`].
    #[serde(default)]
    pub outdated: Vec<Setting>,
    /// [`DevicePosture::needs_setup`].
    #[serde(default)]
    pub needs_setup: Vec<Setting>,
    /// [`DevicePosture::left_out`].
    #[serde(default)]
    pub left_out: Vec<Setting>,
    pub os_version: Option<String>,
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// The digest a device's assigned user is stored as: the SHA-256 of the trimmed, lowercased email,
/// in hex. `None` for a blank email. The People register compares it with the same digest of a
/// person's email (`encode(sha256(convert_to(lower(btrim(email)), 'UTF8')), 'hex')`).
pub fn owner_digest(email: &str) -> Option<String> {
    let normalized = email.trim().to_lowercase();
    (!normalized.is_empty())
        .then(|| open_compliance_core::canonical_json::sha256_hex(normalized.as_bytes()))
}

fn stored_postures(roster: &Roster, postures: &[DevicePosture]) -> Vec<StoredPosture> {
    let ids: BTreeSet<&str> = roster
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect();
    let mut by_id = BTreeMap::new();
    for posture in postures {
        if ids.contains(posture.device_id.as_str()) {
            by_id.insert(
                posture.device_id.as_str(),
                StoredPosture {
                    device_id: posture.device_id.clone(),
                    owner_digest: posture.user_email.as_deref().and_then(owner_digest),
                    disk_encrypted: posture.disk_encrypted,
                    screen_lock: posture.screen_lock,
                    firewall: posture.firewall,
                    antivirus: posture.antivirus,
                    reportable: posture.reportable.clone(),
                    outdated: posture.outdated.clone(),
                    needs_setup: posture.needs_setup.clone(),
                    left_out: posture.left_out.clone(),
                    os_version: posture
                        .os_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|version| !version.is_empty())
                        .map(str::to_owned),
                    last_seen_at: posture.last_seen_at,
                },
            );
        }
    }
    by_id.into_values().collect()
}

/// Removes `provider`'s device roster row for `workspace` in the caller's transaction so a
/// connector that disconnected or changed its account stops contributing to EDR checks. Its devices
/// stay among the assets as last read, but no test passes on them before the next whole read.
pub async fn remove(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    delete(&mut *connection, workspace, provider).await?;
    crate::asset_inventory::stop_counting_devices(connection, workspace, provider).await
}

/// Records that a whole read at `as_of` found no devices, for a manager that contributes only while
/// it manages some: its roster row goes, and its devices are no longer seen.
pub async fn record_none(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    as_of: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    delete(&mut *connection, workspace, provider).await?;
    let none = Roster {
        as_of,
        complete: true,
        devices: Vec::new(),
    };
    crate::asset_inventory::reconcile_devices(connection, workspace, provider, &none).await?;
    Ok(())
}

async fn delete(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM device_rosters WHERE workspace_id = $1 AND provider = $2")
        .bind(workspace)
        .bind(provider.as_str())
        .execute(connection)
        .await?;
    Ok(())
}

/// Marks `provider`'s device roster incomplete at `as_of` while preserving any previously stored
/// healthy `roster->'devices'` JSONB array on conflict. When no row exists yet, inserts an empty
/// incomplete row so the failed run still marks the workspace's combined roster incomplete.
/// Never replaces a newer snapshot (`as_of > EXCLUDED.as_of`).
pub async fn record_incomplete(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    as_of: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let empty = Roster {
        as_of,
        complete: false,
        devices: Vec::new(),
    };
    sqlx::query(
        "INSERT INTO device_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, $2, $3, false, $4)
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of,
             complete = false,
             roster = jsonb_set(
                 jsonb_set(device_rosters.roster, '{asOf}', $5::jsonb),
                 '{complete}',
                 'false'::jsonb
             )
         WHERE device_rosters.as_of <= EXCLUDED.as_of",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(as_of)
    .bind(Json(&empty))
    .bind(Json(as_of))
    .execute(&mut *connection)
    .await?;
    crate::asset_inventory::reconcile_devices(connection, workspace, provider, &empty).await?;
    Ok(())
}

fn has_text(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|text| !text.trim().is_empty())
}

fn keys_compatible(
    a_serial: Option<&str>,
    a_aad: Option<&str>,
    b_serial: Option<&str>,
    b_aad: Option<&str>,
) -> bool {
    if let (Some(a), Some(b)) = (a_serial, b_serial)
        && a != b
    {
        return false;
    }
    if let (Some(a), Some(b)) = (a_aad, b_aad)
        && a != b
    {
        return false;
    }
    true
}

fn entry_compatible(
    existing_providers: &BTreeSet<&'static str>,
    existing_device: &Device,
    incoming_provider: &'static str,
    incoming_serial: Option<&str>,
    incoming_aad: Option<&str>,
) -> bool {
    if existing_providers.contains(incoming_provider) {
        return false;
    }
    let existing_serial = existing_device
        .serial_number
        .as_deref()
        .and_then(normalize_serial);
    let existing_aad = existing_device
        .entra_device_id
        .as_deref()
        .and_then(normalize_entra_device_id);
    keys_compatible(
        existing_serial.as_deref(),
        existing_aad.as_deref(),
        incoming_serial,
        incoming_aad,
    )
}

fn entries_compatible(
    a_providers: &BTreeSet<&'static str>,
    a_device: &Device,
    b_providers: &BTreeSet<&'static str>,
    b_device: &Device,
) -> bool {
    if !a_providers.is_disjoint(b_providers) {
        return false;
    }
    let a_serial = a_device.serial_number.as_deref().and_then(normalize_serial);
    let a_aad = a_device
        .entra_device_id
        .as_deref()
        .and_then(normalize_entra_device_id);
    let b_serial = b_device.serial_number.as_deref().and_then(normalize_serial);
    let b_aad = b_device
        .entra_device_id
        .as_deref()
        .and_then(normalize_entra_device_id);
    keys_compatible(
        a_serial.as_deref(),
        a_aad.as_deref(),
        b_serial.as_deref(),
        b_aad.as_deref(),
    )
}

fn merge_device_fields(target: &mut Device, incoming: &Device) {
    if !has_text(&target.serial_number) && has_text(&incoming.serial_number) {
        target.serial_number = incoming.serial_number.clone();
    }
    if !has_text(&target.entra_device_id) && has_text(&incoming.entra_device_id) {
        target.entra_device_id = incoming.entra_device_id.clone();
    }
    if !has_text(&target.hostname) && has_text(&incoming.hostname) {
        target.hostname = incoming.hostname.clone();
    }
    if target.platform == Platform::Other && incoming.platform != Platform::Other {
        target.platform = incoming.platform;
        if has_text(&incoming.source_platform) {
            target.source_platform = incoming.source_platform.clone();
        }
    } else if !has_text(&target.source_platform) && has_text(&incoming.source_platform) {
        target.source_platform = incoming.source_platform.clone();
    }
}

fn unique_compatible_match(
    map: &BTreeMap<String, Vec<usize>>,
    key: Option<&str>,
    merged: &[Option<(BTreeSet<&'static str>, Device)>],
    incoming_provider: &'static str,
    incoming_serial: Option<&str>,
    incoming_aad: Option<&str>,
) -> Option<usize> {
    let key = key?;
    let indices = map.get(key)?;
    let mut found: Option<usize> = None;
    for &idx in indices {
        let Some((existing_providers, existing_device)) = merged[idx].as_ref() else {
            continue;
        };
        if entry_compatible(
            existing_providers,
            existing_device,
            incoming_provider,
            incoming_serial,
            incoming_aad,
        ) {
            if found.is_some() {
                return None;
            }
            found = Some(idx);
        }
    }
    found
}

fn register_index(map: &mut BTreeMap<String, Vec<usize>>, key: Option<String>, idx: usize) {
    if let Some(key) = key {
        let entry = map.entry(key).or_default();
        if !entry.contains(&idx) {
            entry.push(idx);
        }
    }
}

fn rewrite_index(map: &mut BTreeMap<String, Vec<usize>>, from: usize, to: usize) {
    for indices in map.values_mut() {
        let mut changed = false;
        for idx in indices.iter_mut() {
            if *idx == from {
                *idx = to;
                changed = true;
            }
        }
        if changed {
            let mut deduped = Vec::with_capacity(indices.len());
            for &idx in indices.iter() {
                if !deduped.contains(&idx) {
                    deduped.push(idx);
                }
            }
            *indices = deduped;
        }
    }
}

/// Composes the active device rosters of one workspace into a single [`Recorded`] fleet roster.
///
/// - Zero active rows returns `None`.
/// - A single active row preserves single-MDM parity (un-namespaced device IDs, legacy-compatible
///   `Recorded::single`, and cleared `devices` when incomplete).
/// - Two or more active rows fail closed (`complete = false`, `devices = []`) if any contributing
///   MDM is incomplete, naming every active MDM in `providers` and every incomplete MDM in
///   `incomplete_providers` with `as_of` set to the oldest contributing snapshot.
/// - When all contributing MDMs are complete, namespaces provider-local device IDs as
///   `"{provider}:{id}"` and deduplicates dual-enrolled computers across providers by normalized
///   serial number or Entra device ID (freshest snapshot wins field precedence, missing fields
///   backfill, conflicting identities and within-provider duplicates are never collapsed).
pub(crate) fn compose(mut rows: Vec<(Provider, bool, Roster)>) -> Option<Recorded> {
    rows.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    if rows.is_empty() {
        return None;
    }
    if rows.len() == 1 {
        let (provider, col_complete, mut roster) = rows.pop().unwrap();
        let complete = col_complete && roster.complete;
        if !complete {
            roster.complete = false;
            roster.devices.clear();
        }
        return Some(Recorded::single(provider, roster));
    }

    let providers: Vec<Provider> = rows.iter().map(|(provider, _, _)| *provider).collect();
    let primary = providers[0];
    let as_of = rows.iter().map(|(_, _, roster)| roster.as_of).min()?;
    let incomplete_providers: Vec<Provider> = rows
        .iter()
        .filter(|(_, col_complete, roster)| !(*col_complete && roster.complete))
        .map(|(provider, _, _)| *provider)
        .collect();
    if !incomplete_providers.is_empty() {
        return Some(Recorded {
            provider: primary,
            providers,
            incomplete_providers,
            outdated: false,
            roster: Roster {
                as_of,
                complete: false,
                devices: Vec::new(),
            },
        });
    }

    // Freshest snapshot first (`as_of DESC`, tie-break `provider.as_str() ASC`).
    rows.sort_by(|a, b| {
        b.2.as_of
            .cmp(&a.2.as_of)
            .then_with(|| a.0.as_str().cmp(b.0.as_str()))
    });

    let mut ambiguous_serials: BTreeSet<String> = BTreeSet::new();
    let mut ambiguous_aads: BTreeSet<String> = BTreeSet::new();
    for (_, _, roster) in &rows {
        let mut seen_serials: BTreeSet<String> = BTreeSet::new();
        let mut seen_aads: BTreeSet<String> = BTreeSet::new();
        for device in &roster.devices {
            if let Some(serial) = device.serial_number.as_deref().and_then(normalize_serial)
                && !seen_serials.insert(serial.clone())
            {
                ambiguous_serials.insert(serial);
            }
            if let Some(aad) = device
                .entra_device_id
                .as_deref()
                .and_then(normalize_entra_device_id)
                && !seen_aads.insert(aad.clone())
            {
                ambiguous_aads.insert(aad);
            }
        }
    }

    let mut merged: Vec<Option<(BTreeSet<&'static str>, Device)>> = Vec::new();
    let mut by_serial: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_aad: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (provider, _, mut roster) in rows {
        roster.devices.sort_by(|a, b| a.id.cmp(&b.id));
        let provider_slug = provider.as_str();
        for device in roster.devices {
            let namespaced_id = format!("{provider_slug}:{}", device.id);
            let norm_serial = device.serial_number.as_deref().and_then(normalize_serial);
            let norm_aad = device
                .entra_device_id
                .as_deref()
                .and_then(normalize_entra_device_id);
            let lookup_serial = norm_serial
                .as_deref()
                .filter(|serial| !ambiguous_serials.contains(*serial));
            let lookup_aad = norm_aad
                .as_deref()
                .filter(|aad| !ambiguous_aads.contains(*aad));

            let serial_match = unique_compatible_match(
                &by_serial,
                lookup_serial,
                &merged,
                provider_slug,
                norm_serial.as_deref(),
                norm_aad.as_deref(),
            );
            let aad_match = unique_compatible_match(
                &by_aad,
                lookup_aad,
                &merged,
                provider_slug,
                norm_serial.as_deref(),
                norm_aad.as_deref(),
            );

            match (serial_match, aad_match) {
                (Some(i), Some(j)) if i != j => {
                    let target_idx = i.min(j);
                    let other_idx = i.max(j);
                    let can_bridge = match (&merged[target_idx], &merged[other_idx]) {
                        (Some((tp, td)), Some((op, od))) => entries_compatible(tp, td, op, od),
                        _ => false,
                    };
                    if can_bridge {
                        let (other_providers, other_device) = merged[other_idx].take().unwrap();
                        let (target_providers, target_device) =
                            merged[target_idx].as_mut().unwrap();
                        // `other_idx` came before `device` in freshest-first order, so merge
                        // `other_device` first and `device` second to keep fresher precedence.
                        merge_device_fields(target_device, &other_device);
                        merge_device_fields(target_device, &device);
                        target_providers.extend(other_providers);
                        target_providers.insert(provider_slug);
                        let merged_serial = target_device
                            .serial_number
                            .as_deref()
                            .and_then(normalize_serial)
                            .filter(|serial| !ambiguous_serials.contains(serial));
                        let merged_aad = target_device
                            .entra_device_id
                            .as_deref()
                            .and_then(normalize_entra_device_id)
                            .filter(|aad| !ambiguous_aads.contains(aad));
                        rewrite_index(&mut by_serial, other_idx, target_idx);
                        rewrite_index(&mut by_aad, other_idx, target_idx);
                        register_index(&mut by_serial, merged_serial, target_idx);
                        register_index(&mut by_aad, merged_aad, target_idx);
                    } else {
                        let new_idx = merged.len();
                        merged.push(Some((
                            BTreeSet::from([provider_slug]),
                            Device {
                                id: namespaced_id,
                                ..device
                            },
                        )));
                        register_index(
                            &mut by_serial,
                            norm_serial.filter(|serial| !ambiguous_serials.contains(serial)),
                            new_idx,
                        );
                        register_index(
                            &mut by_aad,
                            norm_aad.filter(|aad| !ambiguous_aads.contains(aad)),
                            new_idx,
                        );
                    }
                }
                (Some(target_idx), _) | (None, Some(target_idx)) => {
                    let (target_providers, target_device) = merged[target_idx].as_mut().unwrap();
                    merge_device_fields(target_device, &device);
                    target_providers.insert(provider_slug);
                    let merged_serial = target_device
                        .serial_number
                        .as_deref()
                        .and_then(normalize_serial)
                        .filter(|serial| !ambiguous_serials.contains(serial));
                    let merged_aad = target_device
                        .entra_device_id
                        .as_deref()
                        .and_then(normalize_entra_device_id)
                        .filter(|aad| !ambiguous_aads.contains(aad));
                    register_index(&mut by_serial, merged_serial, target_idx);
                    register_index(&mut by_aad, merged_aad, target_idx);
                }
                (None, None) => {
                    let new_idx = merged.len();
                    merged.push(Some((
                        BTreeSet::from([provider_slug]),
                        Device {
                            id: namespaced_id,
                            ..device
                        },
                    )));
                    register_index(
                        &mut by_serial,
                        norm_serial.filter(|serial| !ambiguous_serials.contains(serial)),
                        new_idx,
                    );
                    register_index(
                        &mut by_aad,
                        norm_aad.filter(|aad| !ambiguous_aads.contains(aad)),
                        new_idx,
                    );
                }
            }
        }
    }

    let mut devices: Vec<Device> = merged
        .into_iter()
        .flatten()
        .map(|(_, device)| device)
        .collect();
    devices.sort_by(|a, b| a.id.cmp(&b.id));

    Some(Recorded {
        provider: primary,
        providers,
        incomplete_providers: Vec::new(),
        outdated: false,
        roster: Roster {
            as_of,
            complete: true,
            devices,
        },
    })
}

/// The fleet device roster endpoint security tests of `workspace` read, composed across every
/// active (not disconnected) device connector that has recorded a roster row. `None` before any
/// active device connector recorded one.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Recorded>, sqlx::Error> {
    Ok(compose(active_rows(connection, workspace).await?))
}

/// [`latest`] as a test reads it at `now`: once one source was last read in full more than
/// [`crate::roster_age::MAX_AGE_DAYS`] days ago, the roster decides nothing, because a device
/// enrolled since is missing from it.
pub async fn latest_for_checks(
    connection: &mut PgConnection,
    workspace: &str,
    now: DateTime<Utc>,
) -> Result<Option<Recorded>, sqlx::Error> {
    let rows = active_rows(connection, workspace).await?;
    let outdated: BTreeSet<&'static str> = rows
        .iter()
        .filter(|(_, _, roster)| crate::roster_age::outdated(roster.as_of, now))
        .map(|(provider, _, _)| provider.as_str())
        .collect();
    let Some(mut recorded) = compose(rows) else {
        return Ok(None);
    };
    if recorded.roster.complete && !outdated.is_empty() {
        recorded.incomplete_providers = recorded
            .providers()
            .into_iter()
            .filter(|provider| outdated.contains(provider.as_str()))
            .collect();
        recorded.outdated = true;
        recorded.roster.complete = false;
        recorded.roster.devices.clear();
    }
    Ok(Some(recorded))
}

async fn active_rows(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(Provider, bool, Roster)>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, bool, Json<Roster>)>(
        "SELECT dr.provider, dr.complete, dr.roster
         FROM device_rosters dr
         LEFT JOIN connector_inventory ci
           ON ci.workspace_id = dr.workspace_id AND ci.provider = dr.provider
         WHERE dr.workspace_id = $1
           AND ci.disconnected_at IS NULL
         ORDER BY dr.provider ASC",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    rows.into_iter()
        .map(|(provider, complete, Json(roster))| {
            Provider::parse(&provider)
                .map(|provider| (provider, complete, roster))
                .ok_or_else(|| sqlx::Error::Decode("unknown device roster provider".into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn a_posture_is_stored_for_a_device_of_a_complete_roster_with_its_user_as_a_digest() {
        let as_of = Utc.with_ymd_and_hms(2026, 12, 1, 9, 0, 0).unwrap();
        let roster = Roster {
            as_of,
            complete: true,
            devices: vec![device("a", Platform::Macos)],
        };
        let postures = [
            DevicePosture {
                device_id: "a".to_owned(),
                user_email: Some(" Sam@Example.com ".to_owned()),
                disk_encrypted: Some(true),
                os_version: Some(" ".to_owned()),
                ..Default::default()
            },
            DevicePosture {
                device_id: "not-in-roster".to_owned(),
                user_email: Some("lee@example.com".to_owned()),
                ..Default::default()
            },
        ];
        let stored = stored_postures(&roster, &postures);
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].owner_digest, owner_digest("sam@example.com"));
        assert_eq!(stored[0].disk_encrypted, Some(true));
        assert_eq!(stored[0].os_version, None);
        assert!(
            !serde_json::to_string(&stored)
                .unwrap()
                .contains("example.com")
        );
        assert_eq!(owner_digest("  "), None);
    }

    fn device(id: &str, platform: Platform) -> Device {
        Device {
            id: id.to_owned(),
            serial_number: Some(format!("sn-{id}")),
            hostname: Some(format!("{id}.corp.example")),
            entra_device_id: None,
            platform,
            source_platform: Some(format!("{platform:?}")),
        }
    }

    #[test]
    fn compose_refuses_conflicting_identities_preserves_within_provider_duplicates_and_bridges_three_mdms()
     {
        let t1 = Utc.with_ymd_and_hms(2026, 12, 8, 8, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0).unwrap();
        let t3 = Utc.with_ymd_and_hms(2026, 12, 8, 10, 0, 0).unwrap();

        // 1. Symmetric conflict refusal: same placeholder serial "0" with different Entra IDs,
        //    and same Entra ID with different serials, must NEVER merge.
        let conflicted = compose(vec![
            (
                Provider::Intune,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    devices: vec![
                        Device {
                            id: "i-oem".to_owned(),
                            serial_number: Some("0".to_owned()),
                            hostname: Some("win-a.corp.example".to_owned()),
                            entra_device_id: Some(
                                "aaaa0000-0000-4000-8000-000000000001".to_owned(),
                            ),
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                        Device {
                            id: "i-aad".to_owned(),
                            serial_number: Some("SN-REAL-1".to_owned()),
                            hostname: Some("win-c.corp.example".to_owned()),
                            entra_device_id: Some(
                                "bbbb0000-0000-4000-8000-000000000001".to_owned(),
                            ),
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                    ],
                },
            ),
            (
                Provider::Rippling,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    devices: vec![
                        Device {
                            id: "r-oem".to_owned(),
                            serial_number: Some("0".to_owned()),
                            hostname: Some("win-b.corp.example".to_owned()),
                            entra_device_id: Some(
                                "aaaa0000-0000-4000-8000-000000000002".to_owned(),
                            ),
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                        Device {
                            id: "r-aad".to_owned(),
                            serial_number: Some("SN-REAL-2".to_owned()),
                            hostname: Some("win-d.corp.example".to_owned()),
                            entra_device_id: Some(
                                "bbbb0000-0000-4000-8000-000000000001".to_owned(),
                            ),
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                    ],
                },
            ),
        ])
        .unwrap();
        assert_eq!(conflicted.roster.devices.len(), 4);

        // 2. Within-provider duplicates stay distinct, and multi-candidate cross-provider serial
        //    match refuses to pick arbitrarily.
        let ambiguous = compose(vec![
            (
                Provider::Intune,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    devices: vec![
                        Device {
                            id: "dup-1".to_owned(),
                            serial_number: Some("DUP-SERIAL".to_owned()),
                            hostname: Some("dup-1.corp.example".to_owned()),
                            entra_device_id: None,
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                        Device {
                            id: "dup-2".to_owned(),
                            serial_number: Some("DUP-SERIAL".to_owned()),
                            hostname: Some("dup-2.corp.example".to_owned()),
                            entra_device_id: None,
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                    ],
                },
            ),
            (
                Provider::Kandji,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    devices: vec![Device {
                        id: "k-dup".to_owned(),
                        serial_number: Some("DUP-SERIAL".to_owned()),
                        hostname: Some("k-dup.corp.example".to_owned()),
                        entra_device_id: None,
                        platform: Platform::Windows,
                        source_platform: Some("Windows".to_owned()),
                    }],
                },
            ),
        ])
        .unwrap();
        assert_eq!(ambiguous.roster.devices.len(), 3);

        // 3. 3-MDM transitive bridge: Kandji (newest, serial only) + Intune (middle, Entra ID only)
        //    + Rippling (oldest, both serial and Entra ID) collapse into one device keeping
        //    Kandji's fresher ID/hostname and Intune's Entra ID.
        let bridged = compose(vec![
            (
                Provider::Kandji,
                true,
                Roster {
                    as_of: t3,
                    complete: true,
                    devices: vec![Device {
                        id: "k-bridge".to_owned(),
                        serial_number: Some("SN-BRIDGE-1".to_owned()),
                        hostname: Some("freshest-host.corp.example".to_owned()),
                        entra_device_id: None,
                        platform: Platform::Macos,
                        source_platform: Some("Mac".to_owned()),
                    }],
                },
            ),
            (
                Provider::Intune,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    devices: vec![Device {
                        id: "i-bridge".to_owned(),
                        serial_number: None,
                        hostname: Some("middle-host.corp.example".to_owned()),
                        entra_device_id: Some("cccc0000-0000-4000-8000-000000000001".to_owned()),
                        platform: Platform::Macos,
                        source_platform: Some("macOS".to_owned()),
                    }],
                },
            ),
            (
                Provider::Rippling,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    devices: vec![Device {
                        id: "r-bridge".to_owned(),
                        serial_number: Some("SN-BRIDGE-1".to_owned()),
                        hostname: Some("oldest-host.corp.example".to_owned()),
                        entra_device_id: Some("cccc0000-0000-4000-8000-000000000001".to_owned()),
                        platform: Platform::Macos,
                        source_platform: Some("MACOS".to_owned()),
                    }],
                },
            ),
        ])
        .unwrap();
        assert_eq!(bridged.roster.devices.len(), 1);
        let dev = &bridged.roster.devices[0];
        assert_eq!(dev.id, "kandji:k-bridge");
        assert_eq!(dev.serial_number.as_deref(), Some("SN-BRIDGE-1"));
        assert_eq!(
            dev.entra_device_id.as_deref(),
            Some("cccc0000-0000-4000-8000-000000000001")
        );
        assert_eq!(dev.hostname.as_deref(), Some("freshest-host.corp.example"));

        // 4. Incompatible bridge: provider A owns two separate entries (one with serial, one with
        //    Entra ID); provider B carrying both must NOT collapse provider A's two entries.
        let blocked_bridge = compose(vec![
            (
                Provider::Intune,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    devices: vec![
                        Device {
                            id: "i-only-serial".to_owned(),
                            serial_number: Some("SN-SPLIT".to_owned()),
                            hostname: Some("split-1.corp.example".to_owned()),
                            entra_device_id: None,
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                        Device {
                            id: "i-only-aad".to_owned(),
                            serial_number: None,
                            hostname: Some("split-2.corp.example".to_owned()),
                            entra_device_id: Some(
                                "dddd0000-0000-4000-8000-000000000001".to_owned(),
                            ),
                            platform: Platform::Windows,
                            source_platform: Some("Windows".to_owned()),
                        },
                    ],
                },
            ),
            (
                Provider::Rippling,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    devices: vec![Device {
                        id: "r-both".to_owned(),
                        serial_number: Some("SN-SPLIT".to_owned()),
                        hostname: Some("split-both.corp.example".to_owned()),
                        entra_device_id: Some("dddd0000-0000-4000-8000-000000000001".to_owned()),
                        platform: Platform::Windows,
                        source_platform: Some("Windows".to_owned()),
                    }],
                },
            ),
        ])
        .unwrap();
        assert_eq!(blocked_bridge.roster.devices.len(), 3);
    }

    #[test]
    fn compose_refuses_within_provider_duplicate_keys_regardless_of_snapshot_order() {
        let t1 = Utc.with_ymd_and_hms(2026, 12, 8, 8, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0).unwrap();
        let t3 = Utc.with_ymd_and_hms(2026, 12, 8, 10, 0, 0).unwrap();

        let make_device = |id: &str, serial: Option<&str>, aad: Option<&str>| Device {
            id: id.to_owned(),
            serial_number: serial.map(str::to_owned),
            hostname: Some(format!("{id}.corp.example")),
            entra_device_id: aad.map(str::to_owned),
            platform: Platform::Windows,
            source_platform: Some("Windows".to_owned()),
        };

        // 1. Duplicate serial in Kandji vs single Intune in both `as_of` orders.
        let kandji_dups = vec![
            make_device("k-1", Some("  dup-1  "), None),
            make_device("k-2", Some("  dup-1  "), None),
        ];
        let intune_single = vec![make_device(
            "i-1",
            Some("DUP-1"),
            Some("11110000-0000-4000-8000-000000000001"),
        )];

        let kandji_newer = compose(vec![
            (
                Provider::Kandji,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    devices: kandji_dups.clone(),
                },
            ),
            (
                Provider::Intune,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    devices: intune_single.clone(),
                },
            ),
        ])
        .unwrap();
        let ids: Vec<&str> = kandji_newer
            .roster
            .devices
            .iter()
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(ids, vec!["intune:i-1", "kandji:k-1", "kandji:k-2"]);

        let intune_newer = compose(vec![
            (
                Provider::Intune,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    devices: intune_single,
                },
            ),
            (
                Provider::Kandji,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    devices: kandji_dups,
                },
            ),
        ])
        .unwrap();
        assert_eq!(intune_newer.roster.devices.len(), 3);
        let reversed_ids: Vec<&str> = intune_newer
            .roster
            .devices
            .iter()
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(reversed_ids, vec!["intune:i-1", "kandji:k-1", "kandji:k-2"]);

        // 2. Duplicate Entra device ID in Rippling vs single Intune in both `as_of` orders.
        let rippling_aad_dups = vec![
            make_device(
                "r-1",
                None,
                Some("  EEEE0000-0000-4000-8000-000000000001  "),
            ),
            make_device("r-2", None, Some("eeee0000-0000-4000-8000-000000000001")),
        ];
        let intune_aad_single = vec![make_device(
            "i-1",
            None,
            Some("eeee0000-0000-4000-8000-000000000001"),
        )];

        for (rippling_as_of, intune_as_of) in [(t2, t1), (t1, t2)] {
            let composed = compose(vec![
                (
                    Provider::Rippling,
                    true,
                    Roster {
                        as_of: rippling_as_of,
                        complete: true,
                        devices: rippling_aad_dups.clone(),
                    },
                ),
                (
                    Provider::Intune,
                    true,
                    Roster {
                        as_of: intune_as_of,
                        complete: true,
                        devices: intune_aad_single.clone(),
                    },
                ),
            ])
            .unwrap();
            assert_eq!(composed.roster.devices.len(), 3);
        }

        // 3. 3-MDM symmetry: Intune (1) + Jamf Pro (1) + Kandji (2) sharing DUP-3M emit 4 devices
        //    regardless of snapshot ordering.
        for (intune_t, jamf_t, kandji_t) in [(t3, t2, t1), (t2, t1, t3)] {
            let composed = compose(vec![
                (
                    Provider::Intune,
                    true,
                    Roster {
                        as_of: intune_t,
                        complete: true,
                        devices: vec![make_device("i-3m", Some("DUP-3M"), None)],
                    },
                ),
                (
                    Provider::JamfPro,
                    true,
                    Roster {
                        as_of: jamf_t,
                        complete: true,
                        devices: vec![make_device("j-3m", Some("DUP-3M"), None)],
                    },
                ),
                (
                    Provider::Kandji,
                    true,
                    Roster {
                        as_of: kandji_t,
                        complete: true,
                        devices: vec![
                            make_device("k-3m-1", Some("DUP-3M"), None),
                            make_device("k-3m-2", Some("DUP-3M"), None),
                        ],
                    },
                ),
            ])
            .unwrap();
            assert_eq!(composed.roster.devices.len(), 4);
        }

        // 4. Mixed-key invariant: duplicate OEM serial "0" with distinct Entra IDs merges
        //    symmetrically via unique Entra ID when compatible, and still refuses conflicting
        //    raw serial numbers via `keys_compatible`.
        let e1 = "aaaa0000-0000-4000-8000-000000000001";
        let e2 = "aaaa0000-0000-4000-8000-000000000002";
        let intune_mixed = vec![
            make_device("i-1", Some("0"), Some(e1)),
            make_device("i-2", Some("0"), Some(e2)),
        ];
        for (intune_t, rippling_t) in [(t2, t1), (t1, t2)] {
            let compatible = compose(vec![
                (
                    Provider::Intune,
                    true,
                    Roster {
                        as_of: intune_t,
                        complete: true,
                        devices: intune_mixed.clone(),
                    },
                ),
                (
                    Provider::Rippling,
                    true,
                    Roster {
                        as_of: rippling_t,
                        complete: true,
                        devices: vec![make_device("r-1", Some("0"), Some(e1))],
                    },
                ),
            ])
            .unwrap();
            assert_eq!(compatible.roster.devices.len(), 2);

            let conflicting = compose(vec![
                (
                    Provider::Intune,
                    true,
                    Roster {
                        as_of: intune_t,
                        complete: true,
                        devices: intune_mixed.clone(),
                    },
                ),
                (
                    Provider::Rippling,
                    true,
                    Roster {
                        as_of: rippling_t,
                        complete: true,
                        devices: vec![make_device("r-conflict", Some("REAL-SN"), Some(e1))],
                    },
                ),
            ])
            .unwrap();
            assert_eq!(conflicting.roster.devices.len(), 3);
        }

        // 5. `is_provider` identifies exactly the five device-roster providers.
        for provider in [
            Provider::Rippling,
            Provider::Intune,
            Provider::JamfPro,
            Provider::Kandji,
            Provider::Jumpcloud,
        ] {
            assert!(
                is_provider(provider),
                "{provider:?} must be a roster provider"
            );
        }
        for provider in [
            Provider::Github,
            Provider::CrowdstrikeFalcon,
            Provider::MicrosoftDefenderEndpoint,
        ] {
            assert!(
                !is_provider(provider),
                "{provider:?} must not be a roster provider"
            );
        }
    }
}
