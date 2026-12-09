//! ISM control thresholds, backup-capable Entra directory roles, and OS platform normalization
//! helpers for Microsoft Entra ID Essential Eight tests.
//!
//! Every interval, threshold, and role identifier cites its authoritative ISM control or vendor
//! source. Where the ISM states no universal numeric threshold or release catalog, the constant is
//! explicitly `None` so the rule leaves the parameter unset and returns insufficient evidence
//! until an operator configures it or the product owner decides on a policy value.

/// Application permission required to list directory devices (`GET /v1.0/devices`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/device-list?view=graph-rest-1.0>
pub const DEVICES: &str = "Device.Read.All";

/// Application permission required to read Microsoft 365 Backup service status
/// (`GET /v1.0/solutions/backupRestore`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/backuprestoreroot-get?view=graph-rest-1.0>
pub const BACKUP_CONTROL: &str = "BackupRestore-Control.Read.All";

/// Application permission required to list Microsoft 365 Backup protection policies
/// (`GET /v1.0/solutions/backupRestore/protectionPolicies`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/backuprestoreroot-list-protectionpolicies?view=graph-rest-1.0>
pub const BACKUP_CONFIGURATION: &str = "BackupRestore-Configuration.Read.All";

/// Application permission required to list Microsoft 365 Backup restore sessions
/// (`GET /v1.0/solutions/backupRestore/restoreSessions`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/backuprestoreroot-list-restoresessions?view=graph-rest-1.0>
pub const BACKUP_RESTORE: &str = "BackupRestore-Restore.Read.All";

/// Licence and registration requirement for Microsoft Graph `/solutions/backupRestore` APIs.
/// Source: <https://learn.microsoft.com/en-us/graph/api/backuprestoreroot-get?view=graph-rest-1.0>
/// and <https://learn.microsoft.com/en-us/graph/api/resources/serviceapp?view=graph-rest-1.0>
pub const M365_BACKUP_LICENCE: &str =
    "Microsoft 365 Backup Storage and a registered Backup Controller app";

/// Application permission required to read tenant-wide SharePoint and OneDrive settings
/// (`GET /v1.0/admin/sharepoint/settings`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/sharepointsettings-get?view=graph-rest-1.0>
pub const SHAREPOINT_TENANT_SETTINGS: &str = "SharePointTenantSettings.Read.All";

/// Licence requirement for Microsoft Graph `GET /v1.0/admin/sharepoint/settings`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
pub const SHAREPOINT_ONLINE_LICENCE: &str = "Microsoft 365 plan with SharePoint Online";

/// Microsoft Graph v1.0 endpoint returning tenant-wide SharePoint and OneDrive sharing and
/// security settings (`GET` only).
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/sharepointsettings-get?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
pub const SHAREPOINT_SETTINGS_URL: &str =
    "https://graph.microsoft.com/v1.0/admin/sharepoint/settings";

/// Application permission required to list Microsoft 365 and Defender XDR security alerts
/// (`GET /v1.0/security/alerts_v2`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0>
pub const SECURITY_ALERT_READ: &str = "SecurityAlert.Read.All";

/// Licence requirement for Microsoft Graph `GET /v1.0/security/alerts_v2`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0>
pub const DEFENDER_XDR_LICENCE: &str = "Microsoft Defender XDR / Microsoft 365 Defender";

/// Microsoft Graph v1.0 endpoint listing unresolved Microsoft 365 / Defender XDR security alerts
/// (`GET` only, paged via `@odata.nextLink` using Graph's default page size; `$filter` on `status`
/// is documented in the Graph v1.0 reference and `$select` is omitted because it is not listed).
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0>
pub const SECURITY_ALERTS_V2_URL: &str =
    "https://graph.microsoft.com/v1.0/security/alerts_v2?$filter=status%20ne%20%27resolved%27";

/// Application permission required to read Microsoft Secure Score snapshots and control profiles
/// (`GET /v1.0/security/secureScores` and `GET /v1.0/security/secureScoreControlProfiles`).
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/security-list-securescores?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/security-list-securescorecontrolprofiles?view=graph-rest-1.0>
pub const SECURITY_EVENTS_READ: &str = "SecurityEvents.Read.All";

/// Licence requirement for Microsoft Graph Secure Score APIs.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/securescore?view=graph-rest-1.0>
pub const SECURE_SCORE_LICENCE: &str = "Microsoft 365 tenant with Microsoft Secure Score";

/// Microsoft Graph v1.0 endpoint returning the latest daily Microsoft Secure Score snapshot
/// (`$top=1` is directly documented in Microsoft Learn's `list secureScores` example).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-list-securescores?view=graph-rest-1.0>
pub const SECURE_SCORES_LATEST_URL: &str =
    "https://graph.microsoft.com/v1.0/security/secureScores?$top=1";

/// Microsoft Graph v1.0 endpoint listing Microsoft Secure Score control profiles (`GET` only,
/// paged via `@odata.nextLink`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-list-securescorecontrolprofiles?view=graph-rest-1.0>
pub const SECURE_SCORE_CONTROL_PROFILES_URL: &str =
    "https://graph.microsoft.com/v1.0/security/secureScoreControlProfiles";

/// Application permissions required to read Microsoft Purview Unified Audit Log search queries and
/// per-workload records (`GET /v1.0/security/auditLog/queries` and `.../records`).
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-list-auditlogqueries?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/security-auditlogquery-list-records?view=graph-rest-1.0>
pub const AUDIT_LOGS_QUERY_EXCHANGE: &str = "AuditLogsQuery-Exchange.Read.All";
pub const AUDIT_LOGS_QUERY_SHAREPOINT: &str = "AuditLogsQuery-SharePoint.Read.All";
pub const AUDIT_LOGS_QUERY_ONEDRIVE: &str = "AuditLogsQuery-OneDrive.Read.All";
pub const AUDIT_LOGS_QUERY_ENTRA: &str = "AuditLogsQuery-Entra.Read.All";

/// Licence and cloud requirement for Microsoft Graph Purview Unified Audit Log query APIs
/// (Standard: 180-day default, off by default on Business plans; Premium: 1-year default on
/// E5/Purview Suite; global cloud only).
/// Source: <https://learn.microsoft.com/en-us/purview/audit-solutions-overview>
pub const PURVIEW_AUDIT_LICENCE: &str =
    "Microsoft Purview Audit (Standard or Premium, global cloud)";

/// Microsoft Graph v1.0 endpoint listing Microsoft Purview Unified Audit Log queries visible to
/// the current app registration authentication context (`GET` only, paged via `@odata.nextLink`;
/// non-succeeded queries are filtered client-side because neither `$filter` nor `$select` is
/// listed on this endpoint in the Graph v1.0 reference).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-list-auditlogqueries?view=graph-rest-1.0>
pub const AUDIT_LOG_QUERIES_URL: &str =
    "https://graph.microsoft.com/v1.0/security/auditLog/queries";

/// Base URL for Microsoft Graph v1.0 Purview Unified Audit Log queries.
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-auditlogquery-list-records?view=graph-rest-1.0>
pub const AUDIT_LOG_QUERIES_BASE_URL: &str =
    "https://graph.microsoft.com/v1.0/security/auditLog/queries";

/// Application permission required to list Microsoft Entra ID Protection risk detections
/// (`GET /v1.0/identityProtection/riskDetections`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0>
pub const IDENTITY_RISK_EVENT_READ: &str = "IdentityRiskEvent.Read.All";

/// Licence requirement for Microsoft Entra ID Protection risk detections (`riskLevel`,
/// `riskState`, and full Identity Protection detection access).
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/entra/id-protection/overview-identity-protection>
pub const ENTRA_ID_P2_LICENCE: &str = "Microsoft Entra ID P2";

/// Maximum documented `$top` page size for `GET /v1.0/identityProtection/riskDetections`
/// (default page size is 20; maximum is 500).
/// Source: <https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0>
pub const RISK_DETECTIONS_MAX_TOP: u16 = 500;

/// Microsoft Graph v1.0 endpoint listing Microsoft Entra ID Protection risk detections (`GET`
/// only, `$top=500`, paged to the last page via `@odata.nextLink`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0>
pub const RISK_DETECTIONS_URL: &str =
    "https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$top=500";

/// Lightweight Microsoft Graph v1.0 probe verifying `IdentityRiskEvent.Read.All` tenant admin
/// consent and Entra ID Protection availability without requesting PII (`userPrincipalName` or
/// `userDisplayName`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0>
pub const RISK_DETECTIONS_PROBE_URL: &str =
    "https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$top=1&$select=id";

/// Published Microsoft Graph global throttling ceiling (requests per 10 seconds per app across
/// all tenants); individual workloads enforce lower per-tenant limits via HTTP `429` +
/// `Retry-After`.
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits>
pub const GRAPH_GLOBAL_THROTTLE_REQUESTS_PER_10S: u32 = 130_000;

/// Canonical Microsoft 365 Purview Unified Audit Log workload keys.
pub const M365_AUDIT_WORKLOADS: [&str; 4] = ["exchange", "sharepoint", "onedrive", "entra"];

/// Normalizes a Microsoft Graph `auditLogRecord.service` value into a canonical workload key
/// (`"exchange"`, `"sharepoint"`, `"onedrive"`, or `"entra"`), or `None` for other services.
pub fn normalize_audit_log_service(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("exchange") || trimmed.eq_ignore_ascii_case("exchangeonline") {
        Some("exchange")
    } else if trimmed.eq_ignore_ascii_case("sharepoint")
        || trimmed.eq_ignore_ascii_case("sharepointonline")
    {
        Some("sharepoint")
    } else if trimmed.eq_ignore_ascii_case("onedrive")
        || trimmed.eq_ignore_ascii_case("onedriveforbusiness")
    {
        Some("onedrive")
    } else if trimmed.eq_ignore_ascii_case("azureactivedirectory")
        || trimmed.eq_ignore_ascii_case("entra")
        || trimmed.eq_ignore_ascii_case("microsoftentraid")
    {
        Some("entra")
    } else {
        None
    }
}

/// ISM-1407 ("Use latest or previous operating system release") and ISM-1501 ("Replace
/// vendor-unsupported operating systems") state no number of days for `approximateLastSignInDateTime`
/// to distinguish active from stale Microsoft Entra directory devices. Left unset so the test
/// returns insufficient evidence until configured via test settings.
pub const ISM_1407_1501_DEVICE_ACTIVE_WINDOW_DAYS: Option<u16> = None;

/// ISM-1407 ("Use latest or previous operating system release") and ISM-1501 ("Replace
/// vendor-unsupported operating systems") require comparing devices against the current vendor
/// N/N-1 release catalog per operating system platform. Neither the ISM pack nor Microsoft Graph
/// `/v1.0/devices` provides that release catalog, so it is left unset until configured via test
/// settings.
pub const ISM_1407_1501_SUPPORTED_OS_RELEASES: Option<&[&str]> = None;

/// ISM-1511 ("Perform and retain backups of data, applications, and settings per business
/// criticality") delegates backup retention periods to organisational business criticality and
/// business continuity requirements and states no universal minimum number of days. Left unset so
/// the test returns insufficient evidence until configured via test settings.
pub const ISM_1511_MIN_RETENTION_DAYS: Option<u16> = None;

/// ISM-1515 ("Test common-point-in-time restoration from backups during disaster recovery
/// exercises") states no universal restore-testing interval in days. Left unset so the test
/// returns insufficient evidence until configured via test settings.
pub const ISM_1515_RESTORE_TEST_INTERVAL_DAYS: Option<u16> = None;

/// ISM-1228 ("Cyber security events are analysed in a timely manner to identify cyber security
/// incidents") states no universal numeric triage SLA in hours. Left unset so the Microsoft Entra
/// ID Protection risk detections triage rule returns insufficient evidence until configured via
/// test settings.
pub const ISM_1228_TRIAGE_SLA_HOURS: Option<u32> = None;

/// Exact days in one calendar week, used when converting ISO 8601 `PnW` durations.
pub const DAYS_PER_WEEK: u64 = 7;

/// Conservative non-leap calendar year lower bound in days, used when converting ISO 8601 `PnY`
/// durations so retention is never overstated.
pub const DAYS_PER_NON_LEAP_YEAR: u64 = 365;

/// Exact hours in one day, used when converting ISO 8601 `PTnH` durations.
pub const HOURS_PER_DAY: u64 = 24;

/// One built-in Microsoft Entra ID directory role whose permissions grant access to, restoration
/// of, or modification/deletion of Microsoft 365 Backup or Microsoft Entra Backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupCapableRole {
    /// Built-in role template ID (lowercase GUID) from Microsoft Learn Entra built-in roles
    /// permissions reference.
    pub template_id: &'static str,
    pub display_name: &'static str,
    /// True when the role can modify, restore, or offboard backups (ISM-1707, ISM-1814) in
    /// addition to reading/accessing them (ISM-1705, ISM-1706, ISM-1812, ISM-1813).
    pub can_modify_or_delete: bool,
}

/// Microsoft Entra ID built-in directory roles capable of accessing, restoring, modifying, or
/// deleting Microsoft 365 Backup or Microsoft Entra Backup.
///
/// Direct ISM basis (`au-essential-eight-2023-11-ism-2026.09.4`, strategy `E8-RB`):
/// - ISM-1705: "Block non-backup privileged accounts from accessing other users' backups"
/// - ISM-1706: "Block non-backup privileged accounts from accessing their own backups"
/// - ISM-1707: "Prevent non-backup privileged accounts from modifying or deleting backups"
/// - ISM-1812: "Block unprivileged accounts from accessing other users' backups"
/// - ISM-1813: "Block unprivileged accounts from accessing their own backups"
/// - ISM-1814: "Prevent unprivileged accounts from modifying or deleting backups"
///
/// Authoritative role template IDs and permissions verified from Microsoft Learn:
/// - <https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference>
/// - <https://learn.microsoft.com/en-us/microsoft-365/backup/backup-setup>
pub const BACKUP_CAPABLE_ROLES: &[BackupCapableRole] = &[
    BackupCapableRole {
        template_id: "1707125e-0aa2-4d4d-8655-a7c786c76a25",
        display_name: "Microsoft 365 Backup Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "9d3e04ba-3ee4-4d1b-a3a7-9aef423a09be",
        display_name: "SharePoint Backup Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "49eb8f75-97e9-4e37-9b2b-6c3ebfcffa31",
        display_name: "Exchange Backup Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "b6a27b2b-f905-4b2e-81b5-0d90e0ef1fdb",
        display_name: "Entra Backup Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "f42252d9-5400-4d7b-b9ef-cc582dbb8577",
        display_name: "Entra Backup Reader",
        can_modify_or_delete: false,
    },
    BackupCapableRole {
        template_id: "f28a1f50-f6e7-4571-818b-6a12f2af6b6c",
        display_name: "SharePoint Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "99009c4a-3b3f-4957-82a9-9d35e12db77e",
        display_name: "SharePoint Advanced Management Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "29232cdf-9323-42fd-ade2-1d097af3e4de",
        display_name: "Exchange Administrator",
        can_modify_or_delete: true,
    },
    BackupCapableRole {
        template_id: "62e90394-69f5-4237-9190-012177145e10",
        display_name: "Global Administrator",
        can_modify_or_delete: true,
    },
    // Holds `microsoft.backup/allEntities/allProperties/read` in Microsoft Learn's Entra RBAC
    // permissions reference (read access to backup entities: ISM-1705, ISM-1706, ISM-1812, ISM-1813).
    BackupCapableRole {
        template_id: "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
        display_name: "Global Reader",
        can_modify_or_delete: false,
    },
];

/// Looks up a backup-capable built-in role by its template ID (case-insensitive).
pub fn backup_capable_role(template_id: &str) -> Option<&'static BackupCapableRole> {
    BACKUP_CAPABLE_ROLES
        .iter()
        .find(|role| role.template_id.eq_ignore_ascii_case(template_id))
}

/// Supported Microsoft 365 Backup workload keys (normalized lowercase).
/// Source: <https://learn.microsoft.com/en-us/microsoft-365/backup/backup-overview>
pub const M365_BACKUP_WORKLOADS: [&str; 3] = ["exchange", "sharepoint", "onedrive"];

/// Whether `name` names one of the three Microsoft 365 Backup workloads (case-insensitive).
pub fn valid_backup_workload(name: &str) -> bool {
    let trimmed = name.trim();
    M365_BACKUP_WORKLOADS
        .iter()
        .any(|workload| workload.eq_ignore_ascii_case(trimmed))
}

/// Canonical operating system platform keys accepted in `supported_os_releases` entries
/// (`<platform>:<version>`).
pub const SUPPORTED_OS_PLATFORMS: [&str; 7] = [
    "windows",
    "windows-server",
    "macos",
    "ios",
    "ipados",
    "android",
    "linux",
];

fn matches_platform_token(lower: &str, token: &str) -> bool {
    lower == token
        || lower
            .strip_prefix(token)
            .is_some_and(|rest| rest.starts_with([' ', '-', '/', '_']))
}

/// Normalizes a Microsoft Entra device's `operatingSystem` field to a canonical platform key.
/// Distinguishes Windows Server (including `"WindowsServer"` with no space) from Windows client
/// editions/versions (including legacy `"Windows 7"`, `"Windows 8.1"`, `"Windows 10 Enterprise"`,
/// `"Windows 11 Pro"`), and normalizes distro-version Linux strings (e.g. `"Ubuntu 22.04.4 LTS"`).
pub fn normalize_entra_os_platform(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower == "windows-server"
        || lower.contains("windows server")
        || lower.contains("windowsserver")
    {
        Some("windows-server")
    } else if lower == "windows"
        || (lower.starts_with("windows ") && !lower.contains("phone") && !lower.contains("mobile"))
        || [
            "windows7",
            "windows8",
            "windows8.1",
            "windows10",
            "windows11",
        ]
        .iter()
        .any(|token| matches_platform_token(&lower, token))
    {
        Some("windows")
    } else if matches!(lower.as_str(), "macmdm" | "osx" | "os x")
        || matches_platform_token(&lower, "macos")
        || matches_platform_token(&lower, "mac os")
    {
        Some("macos")
    } else if matches_platform_token(&lower, "ipados") || matches_platform_token(&lower, "ipad") {
        Some("ipados")
    } else if matches_platform_token(&lower, "ios") || matches_platform_token(&lower, "iphone") {
        Some("ios")
    } else if matches!(
        lower.as_str(),
        "androidenterprise" | "androidforwork" | "androidngeo" | "androidopensourceproject"
    ) || matches_platform_token(&lower, "android")
    {
        Some("android")
    } else if [
        "linux",
        "ubuntu",
        "rhel",
        "red hat",
        "redhat",
        "debian",
        "fedora",
        "suse",
        "opensuse",
        "sles",
        "centos",
        "rocky",
        "almalinux",
        "alma",
        "oracle linux",
        "arch",
        "manjaro",
        "mint",
        "kali",
        "alpine",
    ]
    .iter()
    .any(|token| matches_platform_token(&lower, token))
    {
        Some("linux")
    } else {
        None
    }
}

fn parse_version_parts(version: &str, reject_leading_zeros: bool) -> Option<Vec<u32>> {
    if version.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for segment in version.split('.') {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if reject_leading_zeros && segment.len() > 1 && segment.starts_with('0') {
            return None;
        }
        parts.push(segment.parse::<u32>().ok()?);
    }
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    Some(parts)
}

/// Validates one `supported_os_releases` operator entry in canonical `<platform>:<version>` form.
///
/// Rejects whitespace anywhere in the entry, unknown platforms, empty/non-numeric segments, more
/// than four dot-separated numeric segments, and non-canonical leading zeros (such as `macos:026`
/// or `windows:10.0.026300`). Platform matching is case-insensitive because the parameter sets
/// `ignore_case: true` and stores entries in lowercase.
pub fn valid_supported_os_release(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((platform, version)) = raw.split_once(':') else {
        return false;
    };
    SUPPORTED_OS_PLATFORMS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(platform))
        && parse_version_parts(version, true).is_some()
}

/// Validates one Entra device `support_date_overrides` entry (`<platform>:<version>=<YYYY-MM-DD>`).
pub fn valid_entra_os_override_entry(raw: &str) -> bool {
    crate::test_settings::parse_override_entry(raw)
        .is_some_and(|(key, _)| valid_supported_os_release(&key))
}

/// Validates one Entra device `release_currency_overrides` entry
/// (`<platform>:<version>=<latest|previous|older>`).
pub fn valid_entra_os_currency_override_entry(raw: &str) -> bool {
    crate::test_settings::parse_currency_override_entry(raw)
        .is_some_and(|(key, _)| valid_supported_os_release(&key))
}

/// Whether `raw` is already in strict canonical lowercase `<platform>:<version>` form as recorded
/// in `DeviceOsInputs::observed_active_releases` and normalized settings.
pub fn is_canonical_os_release(raw: &str) -> bool {
    valid_supported_os_release(raw) && !raw.bytes().any(|b| b.is_ascii_uppercase())
}

/// Normalizes an Entra device's `operatingSystem` and `operatingSystemVersion` into canonical
/// lowercase `<platform>:<a[.b[.c[.d]]]>` form, or returns `None` when missing/unparseable.
pub fn normalize_observed_device_os(
    operating_system: Option<&str>,
    version: Option<&str>,
) -> Option<String> {
    let mut platform = normalize_entra_os_platform(operating_system?)?;
    let parts = parse_version_parts(version?.trim(), false)?;
    // Build 10.0.20348.* is exclusively Windows Server 2022 LTSC (no Windows 10/11 client
    // release uses build 20348), and Microsoft Graph frequently reports `operatingSystem: "Windows"`
    // for Hybrid Entra-joined Windows Server hosts.
    if platform == "windows"
        && parts.len() >= 3
        && parts[0] == 10
        && parts[1] == 0
        && parts[2] == 20348
    {
        platform = "windows-server";
    }
    let formatted = parts
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".");
    Some(format!("{platform}:{formatted}"))
}

/// Splits a canonical `<platform>:<version>` entry into its platform key and numeric version parts.
pub fn split_canonical_os_release(entry: &str) -> Option<(&str, Vec<u32>)> {
    if !is_canonical_os_release(entry) {
        return None;
    }
    let (platform, version) = entry.split_once(':')?;
    let parts = parse_version_parts(version, true)?;
    Some((platform, parts))
}

/// Whether a canonical observed device OS release matches a canonical allowed release entry:
/// exact platform equality and exact dot-segment prefix match (`10.0.26300.10075` matches
/// `10.0.26300`, `26.7.3` matches `26`, while `260.1` does NOT match `26`).
pub fn os_version_matches_allowed(observed: &str, allowed: &str) -> bool {
    let (Some((obs_platform, obs_parts)), Some((allow_platform, allow_parts))) = (
        split_canonical_os_release(observed),
        split_canonical_os_release(allowed),
    ) else {
        return false;
    };
    obs_platform == allow_platform
        && obs_parts.len() >= allow_parts.len()
        && obs_parts[..allow_parts.len()] == allow_parts[..]
}
