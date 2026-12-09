//! One read of the tenant: the directory role holders (active, eligible through Privileged
//! Identity Management, and members of role-holding groups), the account state of each user who
//! holds a role or was selected, the registration details of the selected accounts, and the
//! enforcement data (security defaults and Conditional Access). Each part keeps the time it was
//! read, so the receipt shows the observation time of every fact.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Config,
    constants::{DAYS_PER_NON_LEAP_YEAR, DAYS_PER_WEEK, HOURS_PER_DAY, SHAREPOINT_SETTINGS_URL},
    source::{Fetch, GRAPH, SourceError, list_all},
    valid_guid,
};

/// What one read returned and when it was read.
#[derive(Clone, Debug, PartialEq)]
pub struct Read<T> {
    pub value: Result<T, SourceError>,
    pub observed_at: DateTime<Utc>,
}

impl<T> Read<T> {
    fn now(value: Result<T, SourceError>) -> Self {
        Self {
            value,
            observed_at: Utc::now(),
        }
    }
}

/// How a principal holds a directory role.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRoleHeld)]
pub enum Held {
    /// An active assignment, made directly or activated through Privileged Identity Management.
    Active,
    /// An eligible assignment through Privileged Identity Management.
    Eligible,
    /// Membership of a group that holds the role.
    Group,
}

/// What a role assignment applies to, from its `directoryScopeId`. Conditional Access targets
/// a role only where it is assigned to the whole tenant.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRoleScope)]
pub enum Scope {
    /// `/`: the whole tenant.
    Tenant,
    /// `/administrativeUnits/{id}`: the members of one administrative unit.
    AdministrativeUnit,
    /// `/{id}`: one directory object, such as an app registration.
    Object,
    /// Any other part of the directory.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrincipalKind {
    User,
    Group,
    ServicePrincipal,
    Other,
}

/// One principal holding one role in one way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub principal_id: String,
    pub kind: PrincipalKind,
    pub display_name: Option<String>,
    pub role_id: String,
    pub held: Held,
    pub scope: Scope,
    /// Whether the role is active now: an active assignment, or membership of a group whose
    /// assignment is active. Conditional Access applies to a role only while it is active.
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleDefinition {
    pub name: String,
    /// The template ID Conditional Access names roles by.
    pub template_id: String,
}

/// A user's account state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub display_name: Option<String>,
    pub user_principal_name: Option<String>,
    pub enabled: Option<bool>,
    pub guest: bool,
}

/// A user's registration details from the authentication methods registration report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub registered: bool,
    pub capable: bool,
    pub methods: Vec<String>,
}

/// One Microsoft Entra directory device from `GET /v1.0/devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub display_name: Option<String>,
    pub operating_system: Option<String>,
    pub operating_system_version: Option<String>,
    pub trust_type: Option<String>,
    pub is_managed: Option<bool>,
    pub is_compliant: Option<bool>,
    pub account_enabled: Option<bool>,
    pub approximate_last_sign_in_at: Option<DateTime<Utc>>,
    pub last_sign_in_unparseable: bool,
}

/// A Microsoft 365 Backup workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BackupWorkload {
    Exchange,
    SharePoint,
    OneDrive,
}

impl BackupWorkload {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exchange => "exchange",
            Self::SharePoint => "sharepoint",
            Self::OneDrive => "onedrive",
        }
    }

    pub fn from_odata_type(odata_type: &str) -> Option<Self> {
        let normalized = odata_type.trim();
        if normalized.eq_ignore_ascii_case("#microsoft.graph.exchangeProtectionPolicy")
            || normalized.eq_ignore_ascii_case("#microsoft.graph.exchangeRestoreSession")
        {
            Some(Self::Exchange)
        } else if normalized.eq_ignore_ascii_case("#microsoft.graph.sharePointProtectionPolicy")
            || normalized.eq_ignore_ascii_case("#microsoft.graph.sharePointRestoreSession")
        {
            Some(Self::SharePoint)
        } else if normalized
            .eq_ignore_ascii_case("#microsoft.graph.oneDriveForBusinessProtectionPolicy")
            || normalized.eq_ignore_ascii_case("#microsoft.graph.oneDriveForBusinessRestoreSession")
        {
            Some(Self::OneDrive)
        } else {
            None
        }
    }
}

/// Service activation state from `GET /v1.0/solutions/backupRestore`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupServiceStatus {
    pub status: String,
    pub consumer: Option<String>,
}

/// One Microsoft 365 Backup protection policy from `GET /v1.0/solutions/backupRestore/protectionPolicies`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupProtectionPolicy {
    pub id: String,
    pub display_name: Option<String>,
    pub workload: Option<BackupWorkload>,
    pub status: Option<String>,
    /// Longest valid retention period parsed from `retentionSettings[].period`, in whole days.
    pub retention_days: Option<u64>,
    pub retention_unparseable: bool,
}

/// One Microsoft 365 Backup restore session from `GET /v1.0/solutions/backupRestore/restoreSessions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupRestoreSession {
    pub id: String,
    pub workload: Option<BackupWorkload>,
    pub status: Option<String>,
    pub restore_job_type: Option<String>,
    pub completed_at: Option<DateTime<Utc>>,
    pub completed_at_unparseable: bool,
    pub total_artifacts: Option<u64>,
    pub completed_artifacts: Option<u64>,
    pub in_progress_artifacts: Option<u64>,
    pub failed_artifacts: Option<u64>,
    pub artifact_count_corrupt: bool,
}

/// Tenant-wide SharePoint and OneDrive external sharing capability from Microsoft Graph
/// `GET /v1.0/admin/sharepoint/settings` (`sharingCapability`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SharePointSharingCapability {
    Disabled,
    ExistingExternalUserSharingOnly,
    ExternalUserSharingOnly,
    ExternalUserAndGuestSharing,
}

impl SharePointSharingCapability {
    /// Strictness rank where higher numbers are more permissive (`0` = disabled, `3` = anonymous
    /// Anyone links).
    pub fn rank(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::ExistingExternalUserSharingOnly => 1,
            Self::ExternalUserSharingOnly => 2,
            Self::ExternalUserAndGuestSharing => 3,
        }
    }

    pub fn as_graph_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ExistingExternalUserSharingOnly => "existingExternalUserSharingOnly",
            Self::ExternalUserSharingOnly => "externalUserSharingOnly",
            Self::ExternalUserAndGuestSharing => "externalUserAndGuestSharing",
        }
    }

    pub fn parse_graph(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("disabled") {
            Some(Self::Disabled)
        } else if trimmed.eq_ignore_ascii_case("existingExternalUserSharingOnly") {
            Some(Self::ExistingExternalUserSharingOnly)
        } else if trimmed.eq_ignore_ascii_case("externalUserSharingOnly") {
            Some(Self::ExternalUserSharingOnly)
        } else if trimmed.eq_ignore_ascii_case("externalUserAndGuestSharing") {
            Some(Self::ExternalUserAndGuestSharing)
        } else {
            None
        }
    }
}

/// Tenant-wide SharePoint sharing domain restriction mode from Microsoft Graph
/// `GET /v1.0/admin/sharepoint/settings` (`sharingDomainRestrictionMode`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SharePointDomainRestrictionMode {
    None,
    AllowList,
    BlockList,
}

impl SharePointDomainRestrictionMode {
    pub fn as_graph_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AllowList => "allowList",
            Self::BlockList => "blockList",
        }
    }

    pub fn parse_graph(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            Some(Self::None)
        } else if trimmed.eq_ignore_ascii_case("allowList") {
            Some(Self::AllowList)
        } else if trimmed.eq_ignore_ascii_case("blockList") {
            Some(Self::BlockList)
        } else {
            None
        }
    }
}

/// Tenant-wide SharePoint and OneDrive settings from `GET /v1.0/admin/sharepoint/settings`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharePointTenantSettings {
    pub sharing_capability: SharePointSharingCapability,
    pub sharing_domain_restriction_mode: Option<SharePointDomainRestrictionMode>,
    pub sharing_allowed_domain_list: Vec<String>,
    pub sharing_blocked_domain_list: Vec<String>,
    pub is_legacy_auth_protocols_enabled: Option<bool>,
    pub is_resharing_by_external_users_enabled: Option<bool>,
    pub is_require_accepting_user_to_match_invited_user_enabled: Option<bool>,
    pub is_unmanaged_sync_app_for_tenant_restricted: Option<bool>,
    pub idle_session_sign_out_enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub tenant_id: String,
    pub roles: Read<BTreeMap<String, RoleDefinition>>,
    pub active: Read<Vec<Holding>>,
    pub eligible: Read<Vec<Holding>>,
    /// Users and service principals who hold a role through a role-holding group, one holding
    /// per group role.
    pub via_groups: Read<Vec<Holding>>,
    /// Holdings read from a role listing or a group before it stopped early. They were observed,
    /// so they count, while the listing they come from stays incomplete.
    pub unfinished: Vec<Holding>,
    /// Every user who holds a role or was selected; `None` when Graph has no such user.
    pub users: BTreeMap<String, Read<Option<User>>>,
    /// Every selected account; `None` when the report does not list it.
    pub registration: BTreeMap<String, Read<Option<Registration>>>,
    pub security_defaults: Read<bool>,
    pub policies: Read<Vec<Value>>,
    /// Entra directory devices (`GET /v1.0/devices`).
    pub devices: Read<Vec<Device>>,
    /// Devices read before a pagination or transport gap on `GET /v1.0/devices`.
    pub devices_unfinished: Vec<Device>,
    /// Microsoft 365 Backup Storage root service status (`GET /v1.0/solutions/backupRestore`);
    /// `Ok(None)` when Graph answers 404 (not configured/unavailable).
    pub backup_service: Read<Option<BackupServiceStatus>>,
    /// Microsoft 365 Backup protection policies (`GET /v1.0/solutions/backupRestore/protectionPolicies`).
    pub backup_policies: Read<Vec<BackupProtectionPolicy>>,
    /// Microsoft 365 Backup restore sessions (`GET /v1.0/solutions/backupRestore/restoreSessions`).
    pub backup_restore_sessions: Read<Vec<BackupRestoreSession>>,
    /// Tenant-wide SharePoint and OneDrive sharing settings (`GET /v1.0/admin/sharepoint/settings`).
    pub sharepoint_settings: Read<SharePointTenantSettings>,
}

pub(crate) fn roles_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId")
}

pub(crate) fn active_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleAssignments?$expand=principal")
}

pub(crate) fn eligible_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal")
}

pub fn members_url(group: &str) -> String {
    format!("{GRAPH}/groups/{group}/transitiveMembers?$select=id,displayName")
}

pub(crate) fn user_url(id: &str) -> String {
    format!("{GRAPH}/users/{id}?$select=id,displayName,userPrincipalName,accountEnabled,userType")
}

pub(crate) fn registration_url(id: &str) -> String {
    format!("{GRAPH}/reports/authenticationMethods/userRegistrationDetails/{id}")
}

pub(crate) fn security_defaults_url() -> String {
    format!("{GRAPH}/policies/identitySecurityDefaultsEnforcementPolicy")
}

pub(crate) fn policies_url() -> String {
    format!("{GRAPH}/identity/conditionalAccess/policies")
}

/// Microsoft Graph v1.0 `/v1.0/devices` documents a maximum page size of `$top=999` (default 100).
/// Source: <https://learn.microsoft.com/en-us/graph/api/device-list?view=graph-rest-1.0>
pub(crate) fn devices_url() -> String {
    format!(
        "{GRAPH}/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,trustType,isManaged,isCompliant,accountEnabled,approximateLastSignInDateTime&$top=999"
    )
}

pub(crate) fn backup_restore_root_url() -> String {
    format!("{GRAPH}/solutions/backupRestore")
}

pub(crate) fn backup_protection_policies_url() -> String {
    format!("{GRAPH}/solutions/backupRestore/protectionPolicies")
}

pub(crate) fn backup_restore_sessions_url() -> String {
    format!("{GRAPH}/solutions/backupRestore/restoreSessions")
}

/// Microsoft Graph v1.0 SharePoint tenant settings endpoint (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/sharepointsettings-get?view=graph-rest-1.0>
pub(crate) fn sharepoint_settings_url() -> String {
    SHAREPOINT_SETTINGS_URL.to_owned()
}

fn text(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(str::to_owned)
}

fn kind(principal: &Value) -> PrincipalKind {
    match principal["@odata.type"].as_str() {
        Some("#microsoft.graph.user") => PrincipalKind::User,
        Some("#microsoft.graph.group") => PrincipalKind::Group,
        Some("#microsoft.graph.servicePrincipal") => PrincipalKind::ServicePrincipal,
        _ => PrincipalKind::Other,
    }
}

/// An object ID Microsoft Graph returned, in lowercase; None when it is not a GUID, so it never
/// shapes a request path.
fn object_id(value: &Value, key: &str) -> Option<String> {
    text(value, key)
        .map(|id| id.to_ascii_lowercase())
        .filter(|id| valid_guid(id))
}

/// The scope of an assignment; None when the item names none.
fn scope(item: &Value) -> Option<Scope> {
    let path = item["directoryScopeId"].as_str()?.strip_prefix('/')?;
    Some(match path.split_once('/') {
        None if path.is_empty() => Scope::Tenant,
        None => Scope::Object,
        Some((kind, id)) if kind.eq_ignore_ascii_case("administrativeUnits") && !id.is_empty() => {
            Scope::AdministrativeUnit
        }
        Some(_) => Scope::Other,
    })
}

/// The holdings of a role assignment or eligibility listing. An item without a principal, a
/// role or a scope is refused as an invalid answer.
fn holdings(items: &[Value], held: Held) -> Result<Vec<Holding>, SourceError> {
    items
        .iter()
        .map(|item| {
            let principal_id = object_id(item, "principalId").ok_or(SourceError::Unavailable)?;
            let role_id = text(item, "roleDefinitionId")
                .map(|id| id.to_ascii_lowercase())
                .ok_or(SourceError::Unavailable)?;
            Ok(Holding {
                kind: kind(&item["principal"]),
                display_name: text(&item["principal"], "displayName"),
                principal_id,
                role_id,
                held,
                scope: scope(item).ok_or(SourceError::Unavailable)?,
                active: held == Held::Active,
            })
        })
        .collect()
}

async fn listing<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&[Value]) -> Result<T, SourceError>,
) -> Read<T> {
    let listing = list_all(fetch, url).await;
    Read::now(match listing.gap {
        Some(error) => Err(error),
        None => parse(&listing.items),
    })
}

/// A role holding listing, and the holdings of the pages read before it stopped early.
async fn holding_listing(
    fetch: &impl Fetch,
    url: String,
    held: Held,
) -> (Read<Vec<Holding>>, Vec<Holding>) {
    let listing = list_all(fetch, url).await;
    let parsed = holdings(&listing.items, held);
    match (listing.gap, parsed) {
        (None, parsed) => (Read::now(parsed), Vec::new()),
        (Some(error), Ok(read)) => (Read::now(Err(error)), read),
        (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
    }
}

/// One read that answers `None` when Graph has no such object.
async fn single<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&Value) -> Result<T, SourceError>,
) -> Read<Option<T>> {
    Read::now(match fetch.get(url).await {
        Ok(body) => parse(&body).map(Some),
        Err(SourceError::NotFound) => Ok(None),
        Err(error) => Err(error),
    })
}

fn user(body: &Value) -> Result<User, SourceError> {
    Ok(User {
        display_name: text(body, "displayName"),
        user_principal_name: text(body, "userPrincipalName"),
        enabled: body["accountEnabled"].as_bool(),
        guest: body["userType"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("guest")),
    })
}

/// The registration details of one account. Both flags must be booleans: a missing one is an
/// invalid answer, never "not capable".
fn registration(body: &Value) -> Result<Registration, SourceError> {
    let flag = |key: &str| body[key].as_bool().ok_or(SourceError::Unavailable);
    Ok(Registration {
        registered: flag("isMfaRegistered")?,
        capable: flag("isMfaCapable")?,
        methods: body["methodsRegistered"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    })
}

fn parse_optional_timestamp(value: &Value) -> (Option<DateTime<Utc>>, bool) {
    match value {
        Value::Null => (None, false),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                (None, true)
            } else {
                match DateTime::parse_from_rfc3339(trimmed) {
                    Ok(dt) => (Some(dt.with_timezone(&Utc)), false),
                    Err(_) => (None, true),
                }
            }
        }
        _ => (None, true),
    }
}

/// Parses an ISO 8601 duration string (e.g. `P365D`, `P1Y`, `P4W`, `P1Y10D`, `PT48H`) into a
/// conservative whole-day count using checked arithmetic. Ambiguous calendar months (`M` before
/// `T`), negative, empty, malformed, duplicate-unit, or overflowing durations return `None`.
pub(crate) fn parse_iso8601_duration_days(raw: &str) -> Option<u64> {
    let rest = raw.trim().strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((date, time)) => {
            if time.is_empty() || time.contains('T') {
                return None;
            }
            (date, Some(time))
        }
        None => (rest, None),
    };
    let mut total_days: u64 = 0;
    let mut seen_any = false;
    let mut seen_units = BTreeSet::new();
    let mut parse_section = |section: &str, in_time: bool| -> Option<()> {
        let mut digits = String::new();
        for ch in section.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
            } else {
                if digits.is_empty() || !seen_units.insert((in_time, ch)) {
                    return None;
                }
                let amount = digits.parse::<u64>().ok()?;
                digits.clear();
                seen_any = true;
                let add_days = if in_time {
                    match ch {
                        'H' => amount / HOURS_PER_DAY,
                        'M' => amount / (HOURS_PER_DAY * 60),
                        'S' => amount / (HOURS_PER_DAY * 3600),
                        _ => return None,
                    }
                } else {
                    match ch {
                        'Y' => amount.checked_mul(DAYS_PER_NON_LEAP_YEAR)?,
                        'W' => amount.checked_mul(DAYS_PER_WEEK)?,
                        'D' => amount,
                        // Calendar months vary between 28 and 31 days; never invent a month length.
                        _ => return None,
                    }
                };
                total_days = total_days.checked_add(add_days)?;
            }
        }
        if !digits.is_empty() {
            return None;
        }
        Some(())
    };
    if !date_part.is_empty() {
        parse_section(date_part, false)?;
    }
    if let Some(time_part) = time_part {
        parse_section(time_part, true)?;
    }
    seen_any.then_some(total_days)
}

fn parse_devices(items: &[Value]) -> Result<Vec<Device>, SourceError> {
    let mut seen_ids = BTreeSet::new();
    let mut devices = Vec::with_capacity(items.len());
    for item in items {
        let id = text(item, "id")
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .ok_or(SourceError::Unavailable)?;
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let (approximate_last_sign_in_at, last_sign_in_unparseable) =
            parse_optional_timestamp(&item["approximateLastSignInDateTime"]);
        devices.push(Device {
            id,
            display_name: text(item, "displayName"),
            operating_system: text(item, "operatingSystem"),
            operating_system_version: text(item, "operatingSystemVersion"),
            trust_type: text(item, "trustType"),
            is_managed: item["isManaged"].as_bool(),
            is_compliant: item["isCompliant"].as_bool(),
            account_enabled: item["accountEnabled"].as_bool(),
            approximate_last_sign_in_at,
            last_sign_in_unparseable,
        });
    }
    Ok(devices)
}

fn backup_service_status(body: &Value) -> Result<BackupServiceStatus, SourceError> {
    let service = &body["serviceStatus"];
    let status = service["status"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or(SourceError::Unavailable)?;
    Ok(BackupServiceStatus {
        status,
        consumer: text(service, "backupServiceConsumer"),
    })
}

fn parse_backup_policies(items: &[Value]) -> Result<Vec<BackupProtectionPolicy>, SourceError> {
    items
        .iter()
        .map(|item| {
            let id = text(item, "id")
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let odata_type = text(item, "@odata.type")
                .map(|kind| kind.trim().to_owned())
                .filter(|kind| !kind.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let workload = BackupWorkload::from_odata_type(&odata_type);
            let status = text(item, "status")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let mut retention_days: Option<u64> = None;
            let mut retention_unparseable = false;
            match &item["retentionSettings"] {
                Value::Null => {}
                Value::Array(settings) => {
                    for setting in settings {
                        match setting["period"]
                            .as_str()
                            .and_then(parse_iso8601_duration_days)
                        {
                            Some(days) => {
                                retention_days =
                                    Some(retention_days.map_or(days, |prev| prev.max(days)));
                            }
                            None => {
                                retention_unparseable = true;
                            }
                        }
                    }
                }
                _ => {
                    retention_unparseable = true;
                }
            }
            if retention_unparseable {
                retention_days = None;
            }
            Ok(BackupProtectionPolicy {
                id,
                display_name: text(item, "displayName"),
                workload,
                status,
                retention_days,
                retention_unparseable,
            })
        })
        .collect()
}

fn parse_backup_restore_sessions(
    items: &[Value],
) -> Result<Vec<BackupRestoreSession>, SourceError> {
    items
        .iter()
        .map(|item| {
            let id = text(item, "id")
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let odata_type = text(item, "@odata.type")
                .map(|kind| kind.trim().to_owned())
                .filter(|kind| !kind.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let workload = BackupWorkload::from_odata_type(&odata_type);
            let status = text(item, "status")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let (completed_at, completed_at_unparseable) =
                parse_optional_timestamp(&item["completedDateTime"]);
            let counts = &item["restoreSessionArtifactCount"];
            let mut artifact_count_corrupt = false;
            let (total_artifacts, completed_artifacts, in_progress_artifacts, failed_artifacts) =
                match counts {
                    Value::Null => (None, None, None, None),
                    Value::Object(_) => {
                        let read_u64 = |key: &str, corrupt: &mut bool| match &counts[key] {
                            Value::Null => None,
                            Value::Number(num) => match num.as_u64() {
                                Some(n) => Some(n),
                                None => {
                                    *corrupt = true;
                                    None
                                }
                            },
                            _ => {
                                *corrupt = true;
                                None
                            }
                        };
                        let total = read_u64("total", &mut artifact_count_corrupt);
                        let completed = read_u64("completed", &mut artifact_count_corrupt);
                        let in_progress = read_u64("inProgress", &mut artifact_count_corrupt);
                        let failed = read_u64("failed", &mut artifact_count_corrupt);
                        if let Some(t) = total
                            && (completed.is_some_and(|c| c > t)
                                || in_progress.is_some_and(|p| p > t)
                                || failed.is_some_and(|f| f > t))
                        {
                            artifact_count_corrupt = true;
                        }
                        match completed
                            .unwrap_or(0)
                            .checked_add(in_progress.unwrap_or(0))
                            .and_then(|sum| sum.checked_add(failed.unwrap_or(0)))
                        {
                            None => artifact_count_corrupt = true,
                            Some(sum) if total.is_some_and(|t| sum > t) => {
                                artifact_count_corrupt = true;
                            }
                            Some(_) => {}
                        }
                        (total, completed, in_progress, failed)
                    }
                    _ => {
                        artifact_count_corrupt = true;
                        (None, None, None, None)
                    }
                };
            Ok(BackupRestoreSession {
                id,
                workload,
                status,
                restore_job_type: text(item, "restoreJobType"),
                completed_at,
                completed_at_unparseable,
                total_artifacts,
                completed_artifacts,
                in_progress_artifacts,
                failed_artifacts,
                artifact_count_corrupt,
            })
        })
        .collect()
}

fn parse_optional_bool(body: &Value, key: &str) -> Result<Option<bool>, SourceError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(SourceError::Unavailable),
    }
}

fn parse_domain_list(body: &Value, key: &str) -> Result<Vec<String>, SourceError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut domains = BTreeSet::new();
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(SourceError::Unavailable);
                };
                let normalized = raw.trim().to_ascii_lowercase();
                if normalized.is_empty() || normalized.chars().any(char::is_control) {
                    return Err(SourceError::Unavailable);
                }
                domains.insert(normalized);
            }
            Ok(domains.into_iter().collect())
        }
        Some(_) => Err(SourceError::Unavailable),
    }
}

pub(crate) fn parse_sharepoint_settings(
    body: &Value,
) -> Result<SharePointTenantSettings, SourceError> {
    if !body.is_object() {
        return Err(SourceError::Unavailable);
    }
    let sharing_capability = body
        .get("sharingCapability")
        .and_then(Value::as_str)
        .and_then(SharePointSharingCapability::parse_graph)
        .ok_or(SourceError::Unavailable)?;
    let sharing_domain_restriction_mode = match body.get("sharingDomainRestrictionMode") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(
            SharePointDomainRestrictionMode::parse_graph(raw).ok_or(SourceError::Unavailable)?,
        ),
        Some(_) => return Err(SourceError::Unavailable),
    };
    let sharing_allowed_domain_list = parse_domain_list(body, "sharingAllowedDomainList")?;
    let sharing_blocked_domain_list = parse_domain_list(body, "sharingBlockedDomainList")?;
    let is_legacy_auth_protocols_enabled =
        parse_optional_bool(body, "isLegacyAuthProtocolsEnabled")?;
    let is_resharing_by_external_users_enabled =
        parse_optional_bool(body, "isResharingByExternalUsersEnabled")?;
    let is_require_accepting_user_to_match_invited_user_enabled =
        parse_optional_bool(body, "isRequireAcceptingUserToMatchInvitedUserEnabled")?;
    let is_unmanaged_sync_app_for_tenant_restricted =
        parse_optional_bool(body, "isUnmanagedSyncAppForTenantRestricted")?;
    let idle_session_sign_out_enabled = match body.get("idleSessionSignOut") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => match map.get("isEnabled") {
            Some(Value::Bool(enabled)) => Some(*enabled),
            _ => return Err(SourceError::Unavailable),
        },
        Some(_) => return Err(SourceError::Unavailable),
    };
    Ok(SharePointTenantSettings {
        sharing_capability,
        sharing_domain_restriction_mode,
        sharing_allowed_domain_list,
        sharing_blocked_domain_list,
        is_legacy_auth_protocols_enabled,
        is_resharing_by_external_users_enabled,
        is_require_accepting_user_to_match_invited_user_enabled,
        is_unmanaged_sync_app_for_tenant_restricted,
        idle_session_sign_out_enabled,
    })
}

/// Reads core Microsoft Entra ID and Essential Eight facts for the configured tenant.
pub(crate) async fn snapshot_core(fetch: &impl Fetch, config: &Config) -> Snapshot {
    let roles = listing(fetch, roles_url(), |items| {
        Ok(items
            .iter()
            .filter_map(|item| {
                let id = text(item, "id")?.to_ascii_lowercase();
                Some((
                    id.clone(),
                    RoleDefinition {
                        name: text(item, "displayName").unwrap_or_else(|| id.clone()),
                        template_id: text(item, "templateId")
                            .map_or_else(|| id.clone(), |template| template.to_ascii_lowercase()),
                    },
                ))
            })
            .collect())
    })
    .await;
    let (active, active_unfinished) = holding_listing(fetch, active_url(), Held::Active).await;
    let (eligible, eligible_unfinished) =
        holding_listing(fetch, eligible_url(), Held::Eligible).await;
    let mut unfinished: Vec<Holding> = active_unfinished
        .into_iter()
        .chain(eligible_unfinished)
        .collect();
    // Role-assignable groups cannot be nested, so one transitive listing names every member.
    let groups: BTreeSet<(String, String, Scope, bool)> = [&active, &eligible]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .chain(&unfinished)
        .filter(|holding| holding.kind == PrincipalKind::Group)
        .map(|holding| {
            (
                holding.principal_id.clone(),
                holding.role_id.clone(),
                holding.scope,
                holding.active,
            )
        })
        .collect();
    let mut members = Vec::new();
    let mut members_error = None;
    for group in groups
        .iter()
        .map(|(group, _, _, _)| group)
        .collect::<BTreeSet<_>>()
    {
        let listing = list_all(fetch, members_url(group)).await;
        if let Some(error) = listing.gap {
            members_error.get_or_insert(error);
        }
        for member in listing.items {
            let member_kind = kind(&member);
            if !matches!(
                member_kind,
                PrincipalKind::User | PrincipalKind::ServicePrincipal
            ) {
                continue;
            }
            let Some(id) = object_id(&member, "id") else {
                members_error.get_or_insert(SourceError::Unavailable);
                continue;
            };
            for (_, role, scope, active) in
                groups.iter().filter(|(held_by, _, _, _)| held_by == group)
            {
                members.push(Holding {
                    principal_id: id.clone(),
                    kind: member_kind,
                    display_name: text(&member, "displayName"),
                    role_id: role.clone(),
                    held: Held::Group,
                    scope: *scope,
                    active: *active,
                });
            }
        }
    }
    let via_groups = Read::now(match members_error {
        Some(error) => {
            unfinished.extend(members);
            Err(error)
        }
        None => Ok(members),
    });
    let mut user_ids: BTreeSet<String> = config.accounts.iter().cloned().collect();
    user_ids.extend(
        [&active, &eligible, &via_groups]
            .into_iter()
            .filter_map(|read| read.value.as_ref().ok())
            .flatten()
            .chain(&unfinished)
            .filter(|holding| holding.kind == PrincipalKind::User)
            .map(|holding| holding.principal_id.clone()),
    );
    let mut users = BTreeMap::new();
    for id in user_ids {
        let read = single(fetch, user_url(&id), user).await;
        users.insert(id, read);
    }
    let mut registrations = BTreeMap::new();
    for id in &config.accounts {
        let read = single(fetch, registration_url(id), registration).await;
        registrations.insert(id.clone(), read);
    }
    let security_defaults = Read::now(
        fetch
            .get(security_defaults_url())
            .await
            .and_then(|body| body["isEnabled"].as_bool().ok_or(SourceError::Unavailable)),
    );
    let policies = listing(fetch, policies_url(), |items| Ok(items.to_vec())).await;
    let devices_listing = list_all(fetch, devices_url()).await;
    let (devices, devices_unfinished) =
        match (devices_listing.gap, parse_devices(&devices_listing.items)) {
            (None, parsed) => (Read::now(parsed), Vec::new()),
            (Some(error), Ok(read)) => (Read::now(Err(error)), read),
            (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
        };
    let backup_service = single(fetch, backup_restore_root_url(), backup_service_status).await;
    let backup_policies = listing(
        fetch,
        backup_protection_policies_url(),
        parse_backup_policies,
    )
    .await;
    let backup_restore_sessions = listing(
        fetch,
        backup_restore_sessions_url(),
        parse_backup_restore_sessions,
    )
    .await;
    Snapshot {
        tenant_id: config.tenant_id.clone(),
        roles,
        active,
        eligible,
        via_groups,
        unfinished,
        users,
        registration: registrations,
        security_defaults,
        policies,
        devices,
        devices_unfinished,
        backup_service,
        backup_policies,
        backup_restore_sessions,
        sharepoint_settings: Read::now(Err(SourceError::Unavailable)),
    }
}

/// Reads optional Microsoft 365 workload settings into an existing tenant snapshot (strictly GET).
pub(crate) async fn populate_m365(fetch: &impl Fetch, snapshot: &mut Snapshot) {
    snapshot.sharepoint_settings = Read::now(
        fetch
            .get(sharepoint_settings_url())
            .await
            .and_then(|body| parse_sharepoint_settings(&body)),
    );
}

/// Reads everything the administrator MFA, Essential Eight, and Microsoft 365 rules need for the
/// configured tenant.
pub async fn snapshot(fetch: &impl Fetch, config: &Config) -> Snapshot {
    let mut snapshot = snapshot_core(fetch, config).await;
    populate_m365(fetch, &mut snapshot).await;
    snapshot
}
