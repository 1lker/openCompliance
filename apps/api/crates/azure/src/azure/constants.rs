//! Documented constants for the Azure Essential Eight tests.
//!
//! Every SLA, scan interval and threshold here comes directly from the Australian Signals
//! Directorate Essential Eight ISM baselines (`au-essential-eight-2023-11-ism-2026.09.4`) and
//! the audited IAN-387 research (`strategies.json` / `sources.md`), or from Microsoft's published
//! Azure RBAC and Windows Event Log specifications. Where an ISM control states no fixed number
//! (such as backup retention, backup age, restore-test interval, vault redundancy or soft-delete
//! days), no default is invented here: the operator parameter stays unset and the test records
//! insufficient evidence.

/// ISM-1876 (E8-PA, ML1/ML2/ML3): "Patch critical or exploited vulnerabilities in online services
/// within 48 hours."
/// ISM-1877 (E8-PO, ML1/ML2/ML3): "Patch exploited or critical operating system flaws on
/// internet-facing servers and network devices within 48 hours."
/// ISM-1696 (E8-PO, ML3): "Patch exploited or critical operating system flaws on workstations and
/// internal systems within 48 hours."
pub const CRITICAL_OR_EXPLOITED_PATCH_SLA_HOURS: i64 = 48;

/// ISM-1690 (E8-PA, ML1/ML2/ML3): "Patch non-critical vulnerabilities in online services within
/// two weeks."
/// ISM-1694 (E8-PO, ML1/ML2/ML3): "Patch other operating system flaws on internet-facing servers
/// and network devices within two weeks."
pub const NON_CRITICAL_ONLINE_PATCH_SLA_DAYS: i64 = 14;

/// ISM-1693 (E8-PA, ML2/ML3): "Patch vulnerabilities in other applications within one month."
/// ISM-1695 (E8-PO, ML1/ML2): "Patch operating system vulnerabilities on workstations, internal
/// servers and internal network devices within one month."
/// ISM-1902 (E8-PO, ML3): "Patch other operating system flaws on workstations and internal systems
/// within one month."
/// Audited IAN-387 research (`strategies.json`): "30 days (one month)".
pub const OTHER_PATCH_SLA_DAYS: i64 = 30;

/// ISM-1698 (E8-PA, ML1/ML2/ML3): "Daily vulnerability scanning of online services."
/// ISM-1701 (E8-PO, ML1/ML2/ML3): "Daily vulnerability scanning of internet-facing server and
/// network device operating systems."
/// Audited IAN-387 research (`strategies.json`): "24 hours".
pub const DAILY_SCAN_INTERVAL_HOURS: i64 = 24;

/// ISM-1700 (E8-PA, ML2/ML3): "Fortnightly vulnerability scanning of other applications."
/// ISM-1702 (E8-PO, ML1/ML2/ML3): "Fortnightly vulnerability scanning of workstation, internal
/// server and internal network device operating systems."
/// Audited IAN-387 research (`strategies.json`): "at least fortnightly (every 14 days)".
pub const FORTNIGHTLY_SCAN_INTERVAL_DAYS: i64 = 14;

/// Defender for Cloud paid pricing plans that provide vulnerability assessment scanning on Azure
/// compute, container and cloud-posture workloads (Microsoft Learn Defender for Cloud Pricings
/// REST API `2024-01-01`; audited IAN-387 `strategies.json`).
pub const DEFENDER_VULNERABILITY_PLANS: &[&str] =
    &["VirtualMachines", "Containers", "CloudPosture"];

/// Azure built-in RBAC role definition GUIDs that grant backup data access, restore, modify,
/// delete or role-assignment privileges on Recovery Services and Data Protection backup vaults
/// (Microsoft Learn Azure built-in roles — General and Storage, audited 6 December 2026).
pub const BACKUP_PRIVILEGED_ROLE_IDS: &[(&str, &str)] = &[
    ("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "Owner"),
    ("b24988ac-6180-42a0-ab88-20f7382dd24c", "Contributor"),
    ("5e467623-bb1f-42f4-a55d-6e525e11384b", "Backup Contributor"),
    ("00c29273-979b-4161-815c-10b084fb9324", "Backup Operator"),
    (
        "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
        "User Access Administrator",
    ),
];

/// Azure built-in read-only RBAC role definition GUIDs that grant monitoring/read access only and
/// never permit backup restore, modification or deletion (Microsoft Learn Azure built-in roles).
pub const BACKUP_READ_ONLY_ROLE_IDS: &[(&str, &str)] = &[
    ("acdd72a7-3385-48ef-bd42-f606fba81ae7", "Reader"),
    ("a795c7a0-d4a2-40c1-ae25-d81f01202912", "Backup Reader"),
];

/// Windows Event Log channel for App Control for Business (WDAC) binary/driver execution events
/// (Microsoft Learn: App Control for Business event logs, `CodeIntegrity/Operational`).
pub const WDAC_EVENT_CHANNEL: &str = "Microsoft-Windows-CodeIntegrity/Operational";

/// Windows Event Log channels for AppLocker execution events (Microsoft Learn: Using Event Viewer
/// with AppLocker). Either the complete WDAC channel or the complete AppLocker set satisfies
/// ISM-1660; all four channels are not required simultaneously.
pub const APPLOCKER_EVENT_CHANNELS: &[&str] = &[
    "Microsoft-Windows-AppLocker/EXE and DLL",
    "Microsoft-Windows-AppLocker/MSI and Script",
    "Microsoft-Windows-AppLocker/Packaged app-Execution",
];

/// All Windows Event Log channels associated with ISM-1660 application control logging.
pub const APP_CONTROL_EVENT_CHANNELS: &[&str] = &[
    WDAC_EVENT_CHANNEL,
    "Microsoft-Windows-AppLocker/EXE and DLL",
    "Microsoft-Windows-AppLocker/MSI and Script",
    "Microsoft-Windows-AppLocker/Packaged app-Execution",
];

/// Windows Event Log channel required for ISM-1623 (E8-UH, ML2/ML3: "Centrally log PowerShell
/// module, script block, and transcription events"), per Microsoft PowerShell logging docs
/// (`sources.md` #250, #279, #285).
pub const POWERSHELL_EVENT_CHANNEL: &str = "Microsoft-Windows-PowerShell/Operational";
/// PowerShell Operational Module Logging (4103) and Script Block Logging (4104) Event IDs.
pub const POWERSHELL_MODULE_EVENT_ID: &str = "4103";
pub const POWERSHELL_SCRIPT_BLOCK_EVENT_ID: &str = "4104";

/// Windows Event Log channel required for ISM-1889 (E8-UH, ML2/ML3: "Centrally log command-line
/// process creation events"), per Microsoft Windows Audit Process Creation docs (`sources.md`
/// #278, #280). Process creation is Security Event ID 4688.
pub const SECURITY_EVENT_CHANNEL: &str = "Security";
pub const PROCESS_CREATION_EVENT_ID: &str = "4688";

/// Channel-scoped allowed and blocked/audit Event IDs per Microsoft Learn App Control for Business
/// (`CodeIntegrity/Operational`) and AppLocker (`EXE and DLL`, `MSI and Script`, `Packaged
/// app-Execution`) documentation.
pub const WDAC_ALLOWED_EVENT_IDS: &[&str] = &["3090"];
pub const WDAC_BLOCKED_EVENT_IDS: &[&str] = &["3076", "3077", "3091", "3092"];
pub const APPLOCKER_EXE_ALLOWED_EVENT_IDS: &[&str] = &["8002"];
pub const APPLOCKER_EXE_BLOCKED_EVENT_IDS: &[&str] = &["8003", "8004"];
pub const APPLOCKER_MSI_SCRIPT_ALLOWED_EVENT_IDS: &[&str] = &["8005"];
pub const APPLOCKER_MSI_SCRIPT_BLOCKED_EVENT_IDS: &[&str] = &["8006", "8007"];
pub const APPLOCKER_PACKAGED_ALLOWED_EVENT_IDS: &[&str] = &["8020"];
pub const APPLOCKER_PACKAGED_BLOCKED_EVENT_IDS: &[&str] = &["8021", "8022"];

/// Storage redundancy values accepted for the `backup_required_redundancy` test setting
/// (Azure Backup Recovery Services & Data Protection REST APIs; ISM-1811 states no
/// single fixed redundancy tier, so the setting starts unset until configured on the test's
/// Settings page).
pub const BACKUP_REDUNDANCY_TIERS: &[&str] = &[
    "GeoRedundant",
    "ZoneRedundant",
    "ReadAccessGeoRedundant",
    "ReadAccessGeoZoneRedundant",
];

/// Exact unit multipliers for converting Azure Backup retention periods to days with checked
/// arithmetic (`daily`, `weekly`, `monthly`, `yearly`).
pub const DAYS_PER_WEEK: u32 = 7;
pub const DAYS_PER_MONTH: u32 = 30;
pub const DAYS_PER_YEAR: u32 = 365;
