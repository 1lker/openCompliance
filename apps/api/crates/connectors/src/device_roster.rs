//! The device roster of a device manager or HR IT system, in one shape for every device connector
//! and every endpoint security test that joins managed computers with EDR or protection tools.
//!
//! A roster read in part is never a roster: [`Roster::complete`] is false whenever a listing
//! stopped early, failed a page, redacted required fields, or lacked permission, and a test that
//! reads such a roster records insufficient evidence instead of deciding on the devices it
//! happened to see.
//!
//! Each device connector records the roster of every run with [`record`], and a test of another
//! connector reads it with [`latest`], so it never reads a device manager directly and any later
//! device connector serves it.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::connector_contract::Provider;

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
    /// Managed active devices, sorted deterministically by `id`. Empty when `!complete`.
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

/// A device roster a device connector recorded, and the connector that read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RecordedDeviceRoster)]
pub struct Recorded {
    pub provider: Provider,
    pub roster: Roster,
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
        other => other.as_str(),
    }
}

/// Enforces the persistence invariant before writing: an incomplete roster holds no devices, and
/// a complete roster keeps its devices sorted deterministically by `id`.
fn stored_roster(roster: &Roster) -> Roster {
    if !roster.complete {
        return Roster {
            as_of: roster.as_of,
            complete: false,
            devices: Vec::new(),
        };
    }
    let mut devices = roster.devices.clone();
    devices.sort_by(|a, b| a.id.cmp(&b.id));
    Roster {
        as_of: roster.as_of,
        complete: true,
        devices,
    }
}

/// Records `roster` as the latest one `provider` read for `workspace`, in the caller's
/// transaction. It replaces an earlier one, also when it was read in part, since the managed
/// devices are then not known; an incomplete roster is stored with no devices; it never replaces
/// a roster read later.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &Roster,
) -> Result<(), sqlx::Error> {
    let stored = stored_roster(roster);
    sqlx::query(
        "INSERT INTO device_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of, complete = EXCLUDED.complete, roster = EXCLUDED.roster
         WHERE device_rosters.as_of <= EXCLUDED.as_of",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(stored.as_of)
    .bind(stored.complete)
    .bind(Json(stored))
    .execute(connection)
    .await?;
    Ok(())
}

/// The roster endpoint security tests of `workspace` read: the one a device connector read last.
/// `None` before any device connector recorded one.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Recorded>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<Roster>)>(
        "SELECT provider, roster FROM device_rosters WHERE workspace_id = $1
         ORDER BY as_of DESC, provider LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    row.map(|(provider, Json(roster))| {
        Provider::parse(&provider)
            .map(|provider| Recorded { provider, roster })
            .ok_or_else(|| sqlx::Error::Decode("unknown device roster provider".into()))
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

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
    fn platform_parse_recognizes_common_device_manager_labels_and_keeps_unknowns_other() {
        for (input, expected) in [
            ("MACOS", Platform::Macos),
            ("macOS 15.1", Platform::Macos),
            ("Mac OS X", Platform::Macos),
            ("mac", Platform::Macos),
            ("Darwin", Platform::Macos),
            ("OS X", Platform::Macos),
            ("osx", Platform::Macos),
            ("WINDOWS", Platform::Windows),
            ("Windows 11", Platform::Windows),
            ("WindowsServer2022", Platform::Windows),
            ("win10", Platform::Windows),
            ("win11", Platform::Windows),
            ("Win32", Platform::Windows),
            ("win-64", Platform::Windows),
            ("win", Platform::Windows),
            ("LINUX", Platform::Linux),
            ("Ubuntu 24.04", Platform::Linux),
            ("RHEL 9", Platform::Linux),
            ("Debian 12", Platform::Linux),
            ("Fedora", Platform::Linux),
            ("Red Hat Enterprise Linux", Platform::Linux),
            ("IOS", Platform::Ios),
            ("iOS 18", Platform::Ios),
            ("iPhone", Platform::Ios),
            ("IPADOS", Platform::Ipados),
            ("iPadOS 18", Platform::Ipados),
            ("iPad", Platform::Ipados),
            ("ANDROID", Platform::Android),
            ("Android 15", Platform::Android),
            ("AndroidEnterprise", Platform::Android),
            ("CHROMEOS", Platform::Chromeos),
            ("Chrome OS", Platform::Chromeos),
            ("Chrome-OS", Platform::Chromeos),
            ("", Platform::Other),
            ("   ", Platform::Other),
            ("FreeBSD", Platform::Other),
            ("tvOS", Platform::Other),
            ("macro", Platform::Other),
            ("winter", Platform::Other),
        ] {
            assert_eq!(Platform::parse(input), expected, "{input:?}");
        }
    }

    #[test]
    fn platform_scope_separates_computers_non_computers_and_unknown_other() {
        for computer in [Platform::Macos, Platform::Windows, Platform::Linux] {
            assert!(computer.is_computer(), "{computer:?}");
            assert!(!computer.is_non_computer(), "{computer:?}");
        }
        for mobile in [
            Platform::Ios,
            Platform::Ipados,
            Platform::Android,
            Platform::Chromeos,
        ] {
            assert!(!mobile.is_computer(), "{mobile:?}");
            assert!(mobile.is_non_computer(), "{mobile:?}");
        }
        assert!(!Platform::Other.is_computer());
        assert!(!Platform::Other.is_non_computer());
    }

    #[test]
    fn normalizers_trim_fold_case_and_reject_blank_values() {
        assert_eq!(
            normalize_serial("  c02ab123cd  "),
            Some("C02AB123CD".into())
        );
        assert_eq!(normalize_serial("   "), None);
        assert_eq!(normalize_serial(""), None);

        assert_eq!(
            normalize_hostname("  Laptop-01.Corp.Example.  "),
            Some("laptop-01.corp.example".into())
        );
        assert_eq!(
            normalize_hostname("laptop-01.corp.example ."),
            Some("laptop-01.corp.example".into())
        );
        assert_eq!(normalize_hostname("LAPTOP-01.."), Some("laptop-01".into()));
        assert_ne!(
            normalize_hostname("laptop-01"),
            normalize_hostname("laptop-01.corp.example")
        );
        assert_eq!(normalize_hostname(". ."), None);
        assert_eq!(normalize_hostname(" ... "), None);
        assert_eq!(normalize_hostname("..."), None);
        assert_eq!(normalize_hostname(""), None);

        assert_eq!(
            normalize_entra_device_id("  A1B2C3D4-E5F6-4789-ABCD-0123456789AB "),
            Some("a1b2c3d4-e5f6-4789-abcd-0123456789ab".into())
        );
        assert_eq!(normalize_entra_device_id("  "), None);
    }

    #[test]
    fn source_name_uses_operator_label_for_known_device_connectors() {
        assert_eq!(source_name(Provider::Rippling), "Rippling");
        assert_eq!(source_name(Provider::Intune), "Microsoft Intune");
        assert_eq!(source_name(Provider::JamfPro), "Jamf Pro");
        assert_eq!(source_name(Provider::Kandji), "Kandji (Iru)");
        assert_eq!(source_name(Provider::Jumpcloud), "JumpCloud");
        assert_eq!(source_name(Provider::Github), "github");
    }

    #[test]
    fn computers_returns_none_when_incomplete_and_filters_to_computer_platforms_when_complete() {
        let as_of = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
        let devices = vec![
            device("d1", Platform::Macos),
            device("d2", Platform::Windows),
            device("d3", Platform::Linux),
            device("d4", Platform::Ios),
            device("d5", Platform::Ipados),
            device("d6", Platform::Android),
            device("d7", Platform::Chromeos),
            device("d8", Platform::Other),
        ];

        let incomplete = Roster {
            as_of,
            complete: false,
            devices: devices.clone(),
        };
        assert_eq!(incomplete.computers(), None);

        let complete = Roster {
            as_of,
            complete: true,
            devices,
        };
        let computer_ids: Vec<&str> = complete
            .computers()
            .unwrap()
            .into_iter()
            .map(|item| item.id.as_str())
            .collect();
        assert_eq!(computer_ids, ["d1", "d2", "d3"]);
    }

    #[test]
    fn stored_roster_clears_incomplete_devices_and_sorts_complete_devices_by_id() {
        let as_of = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
        let dirty_incomplete = Roster {
            as_of,
            complete: false,
            devices: vec![device("d2", Platform::Macos)],
        };
        let normalized_incomplete = stored_roster(&dirty_incomplete);
        assert!(!normalized_incomplete.complete);
        assert!(normalized_incomplete.devices.is_empty());

        let unsorted_complete = Roster {
            as_of,
            complete: true,
            devices: vec![
                device("d3", Platform::Linux),
                device("d1", Platform::Macos),
                device("d2", Platform::Windows),
            ],
        };
        let normalized_complete = stored_roster(&unsorted_complete);
        assert!(normalized_complete.complete);
        let ids: Vec<&str> = normalized_complete
            .devices
            .iter()
            .map(|item| item.id.as_str())
            .collect();
        assert_eq!(ids, ["d1", "d2", "d3"]);
    }

    #[test]
    fn recorded_roster_json_round_trips_with_expected_field_names_and_rejects_unknown_fields() {
        let as_of = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
        let recorded = Recorded {
            provider: Provider::Rippling,
            roster: Roster {
                as_of,
                complete: true,
                devices: vec![Device {
                    id: "dev-1".to_owned(),
                    serial_number: Some("C02ABC123".to_owned()),
                    hostname: Some("laptop-01.corp.example".to_owned()),
                    entra_device_id: Some("a1b2c3d4-0000-4000-8000-000000000001".to_owned()),
                    platform: Platform::Macos,
                    source_platform: Some("MACOS".to_owned()),
                }],
            },
        };
        let encoded = serde_json::to_value(&recorded).unwrap();
        assert_eq!(
            encoded,
            json!({
                "provider": "rippling",
                "roster": {
                    "asOf": "2026-12-07T12:00:00Z",
                    "complete": true,
                    "devices": [{
                        "id": "dev-1",
                        "serialNumber": "C02ABC123",
                        "hostname": "laptop-01.corp.example",
                        "entraDeviceId": "a1b2c3d4-0000-4000-8000-000000000001",
                        "platform": "macos",
                        "sourcePlatform": "MACOS"
                    }]
                }
            })
        );
        let decoded: Recorded = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded, recorded);

        let mut tampered = encoded;
        tampered["roster"]["unexpected"] = json!(true);
        assert!(serde_json::from_value::<Recorded>(tampered).is_err());
    }
}
