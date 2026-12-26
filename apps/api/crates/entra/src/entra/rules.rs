//! The administrator MFA rule: every selected account that holds a privileged directory role is
//! capable of multi-factor authentication, and enforcement applies to it. Capability and
//! enforcement are separate parts, as in the Google Workspace administrator check. Rule text,
//! permissions and licences come from the audited research of 4 December 2026 and the issue's
//! connector contract.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::{
    Config,
    collect::{Held, Holding, PrincipalKind, Read, Scope, Snapshot},
    roster::{self, RosterExclusion},
    source::SourceError,
};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
    FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
    catalog::{CatalogRule, RuleVersion},
    identity_evidence::{
        self, AccountObservation, AccountStanding, CheckIdentityEvidence, Difference,
        DifferenceKind, IdentityEvidence, IdentityReceipt,
    },
    portable, settle,
};

pub(super) const COLLECTOR_VERSION: &str = "microsoft-graph-collector@1";
const SOURCE: &str = "Microsoft Graph";

pub use super::constants::{
    AUDIT_LOG_QUERIES_URL, AUDIT_LOGS_QUERY_ENTRA, AUDIT_LOGS_QUERY_EXCHANGE,
    AUDIT_LOGS_QUERY_ONEDRIVE, AUDIT_LOGS_QUERY_SHAREPOINT, BACKUP_CONFIGURATION, BACKUP_CONTROL,
    BACKUP_RESTORE, DEFENDER_XDR_LICENCE, DEVICES, ENTRA_ID_P2_LICENCE, IDENTITY_RISK_EVENT_READ,
    M365_BACKUP_LICENCE, PURVIEW_AUDIT_LICENCE, RISK_DETECTIONS_URL,
    SECURE_SCORE_CONTROL_PROFILES_URL, SECURE_SCORE_LICENCE, SECURE_SCORES_LATEST_URL,
    SECURITY_ALERT_READ, SECURITY_ALERTS_V2_URL, SECURITY_EVENTS_READ, SHAREPOINT_ONLINE_LICENCE,
    SHAREPOINT_SETTINGS_URL, SHAREPOINT_TENANT_SETTINGS,
};
pub use super::essential_eight::{
    BACKUP_ROLE_ASSIGNMENT_CONTROLS, CATALOG_BACKUP_ROLE_ASSIGNMENT_CONTROLS,
    CATALOG_DEVICE_OS_RELEASE_CURRENCY, CATALOG_DEVICE_OS_VERSION_INVENTORY,
    CATALOG_M365_BACKUP_POLICIES, CATALOG_M365_BACKUP_RESTORE_SESSIONS, DEVICE_OS_RELEASE_CURRENCY,
    DEVICE_OS_VERSION_INVENTORY, DEVICE_OS_VERSION_INVENTORY_V1, ESSENTIAL_EIGHT_CATALOG,
    ESSENTIAL_EIGHT_RULES, EssentialEightSettings, HISTORICAL_JUDGES, HISTORICAL_RULES, JUDGES,
    M365_BACKUP_POLICIES, M365_BACKUP_RESTORE_SESSIONS, PARAMETER_INPUTS, PARAMETERS,
    results as essential_eight_results,
};
pub use super::leavers::{
    CATALOG_LEAVERS_DISABLED, LEAVERS_DISABLED, LEAVERS_JUDGE, LEAVERS_PARAMETERS,
};
pub use super::m365::{
    CATALOG_M365_AUDIT_LOG_ACTIVITY, CATALOG_M365_SECURE_SCORE_CONTROLS,
    CATALOG_M365_SECURITY_ALERTS_TRIAGE, CATALOG_M365_SHAREPOINT_EXTERNAL_SHARING,
    M365_AUDIT_LOG_ACTIVITY, M365_CATALOG, M365_JUDGES, M365_PARAMETER_INPUTS, M365_PARAMETERS,
    M365_RULES, M365_SECURE_SCORE_CONTROLS, M365_SECURITY_ALERTS_TRIAGE,
    M365_SHAREPOINT_EXTERNAL_SHARING, M365Settings, results as m365_results,
};
pub use super::risk_detections::{
    CATALOG_RISK_DETECTIONS_TRIAGED, HIGH_RISK_SLA_HOURS, IDENTITY_PROTECTION_JUDGES,
    IDENTITY_PROTECTION_PARAMETER_INPUTS, IDENTITY_PROTECTION_PARAMETERS,
    IDENTITY_PROTECTION_RULES, IdentityProtectionSettings, LOW_RISK_SLA_HOURS,
    MEDIUM_RISK_SLA_HOURS, MIN_RISK_LEVEL, RISK_DETECTIONS_TRIAGED,
    results as identity_protection_results,
};
pub use super::users_mfa::{CATALOG_USERS_MFA, USERS_MFA, USERS_MFA_JUDGE, USERS_MFA_PARAMETERS};

pub const ROLE_MANAGEMENT: &str = "RoleManagement.Read.Directory";
pub const ROLE_ELIGIBILITY: &str = "RoleEligibilitySchedule.Read.Directory";
pub const GROUP_ELIGIBILITY: &str = "PrivilegedEligibilitySchedule.Read.AzureADGroup";
pub const GROUP_MEMBERS: &str = "GroupMember.ReadBasic.All";
pub const USERS: &str = "User.Read.All";
pub const AUDIT_LOG: &str = "AuditLog.Read.All";
pub const POLICIES: &str = "Policy.Read.All";

/// The licence registration details need (the issue's connector contract; the Usage and
/// insights reports need it: authentication methods activity page).
pub const REGISTRATION_LICENCE: &str = "Microsoft Entra ID P1 or P2";
/// The licence eligible assignments through Privileged Identity Management need (Entra ID
/// licensing fundamentals).
pub const PIM_LICENCE: &str = "Microsoft Entra ID P2 or Microsoft Entra ID Governance";
/// The licence Conditional Access needs (Conditional Access overview).
pub const CONDITIONAL_ACCESS_LICENCE: &str = "Microsoft Entra ID P1";
/// "The data in the report is not updated in real-time and may reflect a latency of up to 36
/// hours." <https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity>
pub const REGISTRATION_LAG_HOURS: i32 = 36;

/// One application permission the rule reads with, the fact it unlocks and the licence that
/// fact needs.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraPermission)]
pub struct Permission {
    pub permission: &'static str,
    pub unlocks: &'static str,
    #[schema(required = true)]
    pub licence: Option<&'static str>,
}

pub const PERMISSIONS: [Permission; 19] = [
    Permission {
        permission: ROLE_MANAGEMENT,
        unlocks: "Active directory role assignments and role names",
        licence: None,
    },
    Permission {
        permission: ROLE_ELIGIBILITY,
        unlocks: "Eligible role assignments through Privileged Identity Management",
        licence: Some(PIM_LICENCE),
    },
    Permission {
        permission: GROUP_MEMBERS,
        unlocks: "Members of groups that hold a role",
        licence: None,
    },
    Permission {
        permission: GROUP_ELIGIBILITY,
        unlocks: "Who can activate a membership of a group that holds a role",
        licence: Some(PIM_LICENCE),
    },
    Permission {
        permission: USERS,
        unlocks: "Whether each account is enabled and whether it is a guest, and the addresses that match accounts to people who left",
        licence: None,
    },
    Permission {
        permission: AUDIT_LOG,
        unlocks: "Registration details: MFA capable, MFA registered and the methods registered",
        licence: Some(REGISTRATION_LICENCE),
    },
    Permission {
        permission: POLICIES,
        unlocks: "Security defaults and Conditional Access policies, which say whether MFA is enforced",
        licence: Some(CONDITIONAL_ACCESS_LICENCE),
    },
    Permission {
        permission: DEVICES,
        unlocks: "Directory device operating systems, versions and approximate last sign-in times",
        licence: None,
    },
    Permission {
        permission: BACKUP_CONTROL,
        unlocks: "Microsoft 365 Backup Storage service status",
        licence: Some(M365_BACKUP_LICENCE),
    },
    Permission {
        permission: BACKUP_CONFIGURATION,
        unlocks: "Microsoft 365 Backup protection policies and retention settings",
        licence: Some(M365_BACKUP_LICENCE),
    },
    Permission {
        permission: BACKUP_RESTORE,
        unlocks: "Microsoft 365 Backup restore sessions and artifact outcomes",
        licence: Some(M365_BACKUP_LICENCE),
    },
    Permission {
        permission: SHAREPOINT_TENANT_SETTINGS,
        unlocks: "SharePoint and OneDrive tenant external sharing capability, domain restrictions, and legacy protocol settings",
        licence: Some(SHAREPOINT_ONLINE_LICENCE),
    },
    Permission {
        permission: SECURITY_ALERT_READ,
        unlocks: "Active Microsoft 365 and Defender XDR security alerts",
        licence: Some(DEFENDER_XDR_LICENCE),
    },
    Permission {
        permission: SECURITY_EVENTS_READ,
        unlocks: "Microsoft Secure Score snapshots and control profiles",
        licence: Some(SECURE_SCORE_LICENCE),
    },
    Permission {
        permission: AUDIT_LOGS_QUERY_EXCHANGE,
        unlocks: "Purview Unified Audit Log search queries and Exchange Online audit records",
        licence: Some(PURVIEW_AUDIT_LICENCE),
    },
    Permission {
        permission: AUDIT_LOGS_QUERY_SHAREPOINT,
        unlocks: "Purview Unified Audit Log search queries and SharePoint Online audit records",
        licence: Some(PURVIEW_AUDIT_LICENCE),
    },
    Permission {
        permission: AUDIT_LOGS_QUERY_ONEDRIVE,
        unlocks: "Purview Unified Audit Log search queries and OneDrive for Business audit records",
        licence: Some(PURVIEW_AUDIT_LICENCE),
    },
    Permission {
        permission: AUDIT_LOGS_QUERY_ENTRA,
        unlocks: "Purview Unified Audit Log search queries and Microsoft Entra ID audit records",
        licence: Some(PURVIEW_AUDIT_LICENCE),
    },
    Permission {
        permission: IDENTITY_RISK_EVENT_READ,
        unlocks: "Microsoft Entra ID Protection risk detections and triage state",
        licence: Some(ENTRA_ID_P2_LICENCE),
    },
];

/// Every shipped Microsoft Entra ID rule: Administrator MFA followed by the five Essential Eight
/// rules, the shipped Microsoft 365 rules, the Entra ID Protection risk detections rule, the
/// rule on people who left and the one on MFA for every user.
pub const RULES: [RuleIdentity; 13] = [
    RULE,
    BACKUP_ROLE_ASSIGNMENT_CONTROLS,
    DEVICE_OS_VERSION_INVENTORY,
    DEVICE_OS_RELEASE_CURRENCY,
    M365_BACKUP_POLICIES,
    M365_BACKUP_RESTORE_SESSIONS,
    M365_SHAREPOINT_EXTERNAL_SHARING,
    M365_SECURITY_ALERTS_TRIAGE,
    M365_SECURE_SCORE_CONTROLS,
    M365_AUDIT_LOG_ACTIVITY,
    RISK_DETECTIONS_TRIAGED,
    LEAVERS_DISABLED,
    USERS_MFA,
];

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-entra-id-admin-mfa",
    version: "microsoft-entra-id-admin-mfa@1",
    provider: Provider::Entra,
    permissions: &[
        ROLE_MANAGEMENT,
        ROLE_ELIGIBILITY,
        GROUP_MEMBERS,
        GROUP_ELIGIBILITY,
        USERS,
        AUDIT_LOG,
        POLICIES,
    ],
    check_prefix: "microsoft-entra-id-admin-mfa",
    record_addressed: true,
    title: "Administrator MFA",
    statement: "Every selected account that holds a privileged directory role can do multi-factor authentication, and enforcement applies to it.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The selected accounts that hold a Microsoft Entra directory role in the tenant: active, eligible through Privileged Identity Management, or through a group they are a member of or can become one of through Privileged Identity Management for Groups.",
    how_to_fix: "Require MFA for every administrator role with Conditional Access, or turn on security defaults, and have each administrator register a method that makes them MFA capable.",
    versions: &[RuleVersion {
        version: "microsoft-entra-id-admin-mfa@1",
        checks: "Lists every directory role holder, then reads for each selected holder whether the account is enabled, its registration details and whether security defaults or an enabled Conditional Access policy requires MFA for it.",
        passes_when: "Every enabled member account in the confirmed roster that holds a role is MFA capable and MFA is enforced for it, every part was read in full, and no roster difference is open.",
        fails_when: "An enabled selected account that holds a role is not MFA capable, or neither security defaults nor any enabled Conditional Access policy requires MFA for it.",
        insufficient_when: "A role listing, a group, an account, its registration details or the enforcement data could not be read, for example without the permission or the licence it needs; Microsoft left out what kind of member a group lists; whether a policy requires MFA for an account depends on a condition the test does not know; an undecided roster difference is open; or no roster account holds a role.",
        ..RuleVersion::BASE
    }],
};

/// The stored check's description of each result.
pub(crate) const PASSED: &str = "Every selected administrator is MFA capable and MFA is enforced.";
pub(crate) const FAILED: &str =
    "A selected administrator is not MFA capable or MFA is not enforced for them.";
pub(crate) const INSUFFICIENT: &str = "Not every fact the rule needs could be read.";

pub use crate::connector_contract::identity_evidence::{AccountOutcome, Part};

/// How many of the evaluated accounts satisfy one part of the rule.
#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraPart)]
struct EntraPartSchema {
    satisfied: usize,
    total: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraCapability)]
pub enum Capability {
    Capable,
    /// Registered for MFA, but its methods do not make it MFA capable.
    RegisteredNotCapable,
    NotRegistered,
    /// The registration details could not be read, or the report did not list the account.
    NotRead,
}

impl Capability {
    pub fn enrollment(self) -> identity_evidence::Enrollment {
        match self {
            Self::Capable => identity_evidence::Enrollment::Enrolled,
            Self::RegisteredNotCapable | Self::NotRegistered => {
                identity_evidence::Enrollment::NotEnrolled
            }
            Self::NotRead => identity_evidence::Enrollment::Undetermined,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraEnforcement)]
pub enum Enforcement {
    Enforced,
    NotEnforced,
    /// The enforcement data could not be read, or a policy's conditions leave it open whether it
    /// applies.
    NotDetermined,
}

impl Enforcement {
    pub fn shared(self) -> identity_evidence::Enforcement {
        match self {
            Self::Enforced => identity_evidence::Enforcement::Enforced,
            Self::NotEnforced => identity_evidence::Enforcement::NotEnforced,
            Self::NotDetermined => identity_evidence::Enforcement::Undetermined,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraEnforcementSource)]
pub enum EnforcementSource {
    SecurityDefaults,
    ConditionalAccess,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraAccountOutcome)]
enum EntraAccountOutcomeSchema {
    Passed,
    Failed,
    InsufficientEvidence,
    Excluded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraExclusion)]
pub enum Exclusion {
    Disabled,
    NoRole,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRoleHolding)]
pub struct RoleHolding {
    pub role: String,
    pub held: Held,
    /// A role scoped to part of the directory still makes the account an administrator there.
    pub scope: Scope,
    /// Whether the role takes effect only once it is activated through Privileged Identity
    /// Management; left out when it is active, and on a run made before Open Compliance kept it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// Merges holdings that differ only in `on_demand`: a role held both ways is active now.
fn merged(mut roles: Vec<RoleHolding>) -> Vec<RoleHolding> {
    let key = |role: &RoleHolding| (role.role.clone(), role.held, role.scope);
    roles.sort_by_key(|role| (key(role), role.on_demand));
    roles.dedup_by_key(|role| key(role));
    roles
}

/// One selected account and its facts, each with the time it was read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraAccount)]
pub struct AccountEvidence {
    pub object_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    /// Null when the account could not be read.
    #[schema(required = true)]
    pub enabled: Option<bool>,
    pub roles: Vec<RoleHolding>,
    pub capability: Capability,
    /// Registered for MFA, which is weaker than capable; null when not read.
    #[schema(required = true)]
    pub registered: Option<bool>,
    pub methods: Vec<String>,
    pub enforcement: Enforcement,
    #[schema(required = true)]
    pub enforced_by: Option<EnforcementSource>,
    /// The Conditional Access policies that decided enforcement: those that require MFA for the
    /// account, or, when it is not determined, those whose conditions leave it open.
    pub policies: Vec<String>,
    #[schema(value_type = EntraAccountOutcomeSchema)]
    pub outcome: AccountOutcome,
    #[schema(required = true)]
    pub excluded: Option<Exclusion>,
    pub account_observed_at: DateTime<Utc>,
    pub roles_observed_at: DateTime<Utc>,
    pub registration_observed_at: DateTime<Utc>,
    pub enforcement_observed_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraHolderKind)]
pub enum HolderKind {
    Guest,
    ServicePrincipal,
    /// A member account outside the confirmed roster with no exclusion in force.
    NotSelected,
    /// A member account accepted outside the confirmed roster by an exclusion in force.
    Excluded,
}

/// A role holder that is not evaluated: guests, service principals, excluded accounts, and
/// unselected member accounts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRoleHolder)]
pub struct HolderEvidence {
    pub object_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    /// Null for an application, for an account that could not be read, and on a run made before
    /// Open Compliance kept it.
    #[serde(default)]
    #[schema(required = true)]
    pub enabled: Option<bool>,
    pub kind: HolderKind,
    pub roles: Vec<RoleHolding>,
    #[serde(default)]
    #[schema(required = true)]
    pub exclusion: Option<RosterExclusion>,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRosterDifferenceKind)]
enum EntraRosterDifferenceKindSchema {
    Unexpected,
    Removed,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = EntraRosterDifference)]
struct EntraRosterDifferenceSchema {
    user_id: String,
    kind: EntraRosterDifferenceKindSchema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraReadState)]
pub enum ReadState {
    Read,
    /// Graph refused it: the permission is missing or the tenant lacks the licence.
    Refused,
    /// Graph could not be read in full for another reason.
    Unread,
}

/// What one run found, stored on the run and shown on the connection screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraEvidence)]
pub struct Evidence {
    #[schema(value_type = EntraPartSchema)]
    pub capability: Part,
    #[schema(value_type = EntraPartSchema)]
    pub enforcement: Part,
    /// Null when security defaults could not be read.
    #[schema(required = true)]
    pub security_defaults: Option<bool>,
    pub eligible_assignments: ReadState,
    /// Who can activate a membership of a role-holding group. Null on a run made before Open
    /// Compliance read it.
    #[serde(default)]
    #[schema(required = true)]
    pub eligible_group_members: Option<ReadState>,
    pub registration_details: ReadState,
    pub conditional_access: ReadState,
    pub accounts: Vec<AccountEvidence>,
    pub other_holders: Vec<HolderEvidence>,
    #[serde(default)]
    #[schema(required = true, value_type = Vec<EntraRosterDifferenceSchema>)]
    pub differences: Vec<Difference>,
    /// When every holder of a directory role had been read to the end of every list; `None` when
    /// a part was missing. The run keeps it in its own column, so the stored evidence and the API
    /// leave it out.
    #[serde(skip)]
    pub administrators_read_at: Option<DateTime<Utc>>,
}

impl Evidence {
    /// Whether a run that read every administrator did so in a tenant without the licence for
    /// Privileged Identity Management: only then does such a run lack the eligible assignments.
    pub fn privileged_identity_management_missing(&self) -> bool {
        self.eligible_assignments != ReadState::Read
    }

    /// Derives open roster differences from stored evidence that predates the persisted
    /// `differences` field.
    pub fn derived_differences(&self) -> Vec<Difference> {
        let mut derived: Vec<Difference> = self
            .other_holders
            .iter()
            .filter(|holder| holder.kind == HolderKind::NotSelected)
            .map(|holder| Difference {
                user_id: holder.object_id.clone(),
                kind: DifferenceKind::Unexpected,
            })
            .chain(
                self.accounts
                    .iter()
                    .filter(|account| account.excluded == Some(Exclusion::NoRole))
                    .map(|account| Difference {
                        user_id: account.object_id.clone(),
                        kind: DifferenceKind::Removed,
                    }),
            )
            .collect();
        crate::admin_roster::sort_and_dedup_differences(&mut derived);
        derived
    }
}

fn read_state<T>(read: &Read<T>) -> ReadState {
    match &read.value {
        Ok(_) => ReadState::Read,
        Err(SourceError::Refused | SourceError::NoPrivilegedIdentityManagement) => {
            ReadState::Refused
        }
        Err(_) => ReadState::Unread,
    }
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Whether one Conditional Access policy requires MFA for the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applies {
    Yes,
    No,
    /// The policy names groups or narrows sign-ins by conditions, so whether it requires MFA for
    /// this account is not determined.
    Open,
}

/// What one grant control says about MFA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Control {
    Mfa,
    NotMfa,
    /// A control that may or may not be MFA: an authentication strength that does not say what
    /// it satisfies, or a custom control.
    Unknown,
}

/// Whether the policy's grant requires MFA on its own. Every control counts: the built-in
/// controls, an authentication strength, terms of use and custom controls. An authentication
/// strength is MFA only when it says it satisfies MFA. Under OR, a control that is not MFA lets
/// a sign-in through without it; several controls joined by neither AND nor OR leave it open.
fn requires_mfa(policy: &Value) -> Applies {
    let grant = &policy["grantControls"];
    let mut controls: Vec<Control> = strings(&grant["builtInControls"])
        .iter()
        .map(|control| {
            if control.eq_ignore_ascii_case("mfa") {
                Control::Mfa
            } else {
                Control::NotMfa
            }
        })
        .collect();
    let strength = &grant["authenticationStrength"];
    if !strength.is_null() {
        controls.push(match strength["requirementsSatisfied"].as_str() {
            Some(satisfied) if satisfied.eq_ignore_ascii_case("mfa") => Control::Mfa,
            Some(satisfied) if satisfied.eq_ignore_ascii_case("none") => Control::NotMfa,
            _ => Control::Unknown,
        });
    }
    controls.extend(
        strings(&grant["termsOfUse"])
            .iter()
            .map(|_| Control::NotMfa),
    );
    controls.extend(
        strings(&grant["customAuthenticationFactors"])
            .iter()
            .map(|_| Control::Unknown),
    );
    if controls.iter().all(|control| *control == Control::NotMfa) {
        return Applies::No;
    }
    if controls.iter().all(|control| *control == Control::Mfa) {
        return Applies::Yes;
    }
    match grant["operator"].as_str() {
        Some(operator)
            if operator.eq_ignore_ascii_case("AND") && controls.contains(&Control::Mfa) =>
        {
            Applies::Yes
        }
        Some(operator)
            if operator.eq_ignore_ascii_case("OR") && controls.contains(&Control::NotMfa) =>
        {
            Applies::No
        }
        _ => Applies::Open,
    }
}

/// Whether a condition holds anything: a value other than null or an empty text, list or object.
fn set(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => items.iter().any(set),
        Value::Object(fields) => fields.values().any(set),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// The conditions `narrowed` and `applies` read one by one.
const READ_CONDITIONS: &[&str] = &[
    "applications",
    "clientAppTypes",
    "locations",
    "platforms",
    "signInRiskLevels",
    "userRiskLevels",
    "users",
];

/// Conditions that narrow which sign-ins a policy covers. A condition this release does not know
/// narrows it too, so a policy never counts for more sign-ins than it states.
fn narrowed(conditions: &Value) -> bool {
    let all = |values: Vec<&str>| values.iter().any(|value| value.eq_ignore_ascii_case("all"));
    let locations = &conditions["locations"];
    let client_apps = strings(&conditions["clientAppTypes"]);
    (!locations.is_null()
        && (!all(strings(&locations["includeLocations"]))
            || !strings(&locations["excludeLocations"]).is_empty()))
        || !conditions["platforms"].is_null()
        || !strings(&conditions["signInRiskLevels"]).is_empty()
        || !strings(&conditions["userRiskLevels"]).is_empty()
        || (!client_apps.is_empty() && !all(client_apps))
        || !strings(&conditions["applications"]["excludeApplications"]).is_empty()
        || set(&conditions["applications"]["applicationFilter"])
        || conditions.as_object().is_some_and(|fields| {
            fields.iter().any(|(key, value)| {
                !key.contains('@') && !READ_CONDITIONS.contains(&key.as_str()) && set(value)
            })
        })
}

/// The templates of the roles an account holds: every role it holds, those held for the whole
/// tenant, and those of the tenant-wide roles active now.
struct Templates {
    held: BTreeSet<String>,
    tenant_wide: BTreeSet<String>,
    active: BTreeSet<String>,
}

/// `roles_known` says whether every role holding was read: when one was not, the account may
/// hold a role the policy includes or excludes that `templates` does not show. A policy that
/// includes roles covers an account only through a tenant-wide role active now: Conditional
/// Access applies to a role only while it is active, so an account that is only eligible for an
/// included role is left open, and it does not apply to a role scoped to an administrative unit
/// or an object, so such a role is no match. A policy that excludes a role the account may
/// activate does not cover it.
fn applies(policy: &Value, account: &str, templates: &Templates, roles_known: bool) -> Applies {
    if policy["state"].as_str() != Some("enabled") {
        return Applies::No;
    }
    let required = requires_mfa(policy);
    if required == Applies::No {
        return Applies::No;
    }
    let conditions = &policy["conditions"];
    let all = |values: Vec<&str>| values.iter().any(|value| value.eq_ignore_ascii_case("all"));
    if !all(strings(&conditions["applications"]["includeApplications"])) {
        return Applies::No;
    }
    let users = &conditions["users"];
    let named = |key: &str| {
        strings(&users[key])
            .iter()
            .any(|id| id.eq_ignore_ascii_case(account))
    };
    let role = |key: &str, held: &BTreeSet<String>| {
        strings(&users[key])
            .iter()
            .any(|id| held.contains(&id.to_ascii_lowercase()))
    };
    if named("excludeUsers") || role("excludeRoles", &templates.held) {
        return Applies::No;
    }
    let included = all(strings(&users["includeUsers"]))
        || named("includeUsers")
        || role("includeRoles", &templates.active);
    let by_group = !strings(&users["includeGroups"]).is_empty();
    let unread = |key: &str| !roles_known && !strings(&users[key]).is_empty();
    let maybe_included = unread("includeRoles") || role("includeRoles", &templates.tenant_wide);
    if !included && !by_group && !maybe_included {
        return Applies::No;
    }
    if !included
        || unread("excludeRoles")
        || !strings(&users["excludeGroups"]).is_empty()
        || narrowed(conditions)
        || required == Applies::Open
    {
        return Applies::Open;
    }
    Applies::Yes
}

/// Enforcement for one account: security defaults first, then every enabled Conditional Access
/// policy. Missing data never reads as enforced.
fn enforcement(
    snapshot: &Snapshot,
    account: &str,
    templates: &Templates,
    roles_known: bool,
) -> (Enforcement, Option<EnforcementSource>, Vec<String>) {
    if snapshot.security_defaults.value == Ok(true) {
        return (
            Enforcement::Enforced,
            Some(EnforcementSource::SecurityDefaults),
            Vec::new(),
        );
    }
    let Ok(policies) = &snapshot.policies.value else {
        return (Enforcement::NotDetermined, None, Vec::new());
    };
    let mut covering = Vec::new();
    let mut open = Vec::new();
    for policy in policies {
        let name = || {
            policy["displayName"]
                .as_str()
                .or(policy["id"].as_str())
                .unwrap_or_default()
                .to_owned()
        };
        match applies(policy, account, templates, roles_known) {
            Applies::Yes => covering.push(name()),
            Applies::Open => open.push(name()),
            Applies::No => {}
        }
    }
    if !covering.is_empty() {
        covering.sort();
        return (
            Enforcement::Enforced,
            Some(EnforcementSource::ConditionalAccess),
            covering,
        );
    }
    // Without security defaults read as off, an uncovered account is not determined.
    if !open.is_empty() || snapshot.security_defaults.value != Ok(false) {
        open.sort();
        (Enforcement::NotDetermined, None, open)
    } else {
        (Enforcement::NotEnforced, None, Vec::new())
    }
}

fn role_name(snapshot: &Snapshot, role_id: &str) -> String {
    snapshot
        .roles
        .value
        .as_ref()
        .ok()
        .and_then(|roles| roles.get(role_id))
        .map_or_else(|| role_id.to_owned(), |role| role.name.clone())
}

fn template(snapshot: &Snapshot, role_id: &str) -> String {
    snapshot
        .roles
        .value
        .as_ref()
        .ok()
        .and_then(|roles| roles.get(role_id))
        .map_or_else(|| role_id.to_owned(), |role| role.template_id.clone())
        .to_ascii_lowercase()
}

/// Whether Microsoft Graph answered anything at all: a run that read nothing has unknown
/// coverage, not partial.
fn snapshot_observed(snapshot: &Snapshot) -> bool {
    snapshot.roles.value.is_ok()
        || snapshot.active.value.is_ok()
        || snapshot.eligible.value.is_ok()
        || !snapshot.unfinished.is_empty()
        || snapshot.security_defaults.value.is_ok()
        || snapshot.policies.value.is_ok()
        || snapshot.users.values().any(|read| read.value.is_ok())
        || snapshot
            .registration
            .values()
            .any(|read| read.value.is_ok())
}

/// When the run had read every holder of a directory role, or `None` when any of them may be
/// missing: a role listing, a group, the role names or a holder's account was not read in full, or
/// Microsoft Graph left out what a holder is, which may be a group whose members were not read.
/// A tenant without the licence for Privileged Identity Management has no eligible holder, so its
/// active assignments are the whole list ([`Evidence::privileged_identity_management_missing`]).
fn administrators_read_at(snapshot: &Snapshot, holdings: &[&Holding]) -> Option<DateTime<Utc>> {
    let lists = [
        &snapshot.active,
        &snapshot.eligible,
        &snapshot.via_groups,
        &snapshot.eligible_via_groups,
    ];
    let unlicensed =
        |read: &Read<Vec<Holding>>| read.value == Err(SourceError::NoPrivilegedIdentityManagement);
    // The licence covers both lists, so a holder who can activate a role contradicts the answer.
    let none_eligible = unlicensed(&snapshot.eligible);
    if snapshot.active.value.is_err()
        || snapshot.via_groups.value.is_err()
        || (snapshot.eligible.value.is_err() && !none_eligible)
        || (snapshot.eligible_via_groups.value.is_err()
            && !(none_eligible && unlicensed(&snapshot.eligible_via_groups)))
        || (none_eligible && holdings.iter().any(|holding| !holding.active))
        || snapshot.roles.value.is_err()
        || holdings
            .iter()
            .any(|holding| holding.kind == PrincipalKind::Other)
    {
        return None;
    }
    let mut read_at = lists
        .iter()
        .map(|read| read.observed_at)
        .fold(snapshot.roles.observed_at, DateTime::max);
    for holding in holdings
        .iter()
        .filter(|holding| holding.kind == PrincipalKind::User)
    {
        let account = snapshot.users.get(&holding.principal_id)?;
        account.value.as_ref().ok()?;
        read_at = read_at.max(account.observed_at);
    }
    Some(read_at)
}

/// The rule over the snapshot: the evidence and the coverage of the run.
#[cfg(any(test, feature = "test-support"))]
pub fn evaluate(snapshot: &Snapshot, config: &Config) -> (Evidence, Coverage, Outcome) {
    evaluate_with_roster(
        snapshot,
        &roster::from_accounts(config.legacy_accounts().unwrap_or(&[])),
        snapshot.active.observed_at,
    )
}

/// The rule over the snapshot evaluated against the confirmed roster and active exclusions.
pub fn evaluate_with_roster(
    snapshot: &Snapshot,
    decisions: &roster::Decisions,
    as_of: DateTime<Utc>,
) -> (Evidence, Coverage, Outcome) {
    let expected = decisions.expected();
    let excluded_ids = decisions.excluded_ids();
    let active_exclusions = decisions.active_exclusions(as_of);
    let holdings: Vec<_> = snapshot.holdings().collect();
    let roles_of = |id: &str| -> Vec<RoleHolding> {
        let roles = holdings
            .iter()
            .filter(|holding| holding.principal_id == id && holding.kind == PrincipalKind::User)
            .map(|holding| RoleHolding {
                role: role_name(snapshot, &holding.role_id),
                held: holding.held,
                scope: holding.scope,
                on_demand: !holding.active,
            })
            .collect();
        merged(roles)
    };
    let roles_read = snapshot.active.value.is_ok()
        && snapshot.eligible.value.is_ok()
        && snapshot.via_groups.value.is_ok()
        && snapshot.eligible_via_groups.value.is_ok();
    // Conditional Access names roles by template: without the role definitions a role held
    // under another ID may be one a policy includes or excludes.
    let templates_known = roles_read && snapshot.roles.value.is_ok();
    let user_of = |id: &str| {
        snapshot
            .users
            .get(id)
            .and_then(|read| read.value.as_ref().ok())
            .and_then(Option::as_ref)
    };
    // Guests and service principals are listed, not evaluated, even when selected.
    let not_member = |id: &str| {
        user_of(id).is_some_and(|user| user.guest)
            || holdings.iter().any(|holding| {
                holding.principal_id == id && holding.kind == PrincipalKind::ServicePrincipal
            })
    };
    let roles_observed_at = snapshot
        .active
        .observed_at
        .max(snapshot.eligible.observed_at)
        .max(snapshot.via_groups.observed_at)
        .max(snapshot.eligible_via_groups.observed_at);
    let enforcement_observed_at = snapshot
        .security_defaults
        .observed_at
        .max(snapshot.policies.observed_at);
    let mut capability = Part::default();
    let mut enforced = Part::default();
    let mut accounts = Vec::new();
    let mut unread = false;
    for id in &expected {
        if not_member(id.as_str()) {
            continue;
        }
        let account = snapshot.users.get(id);
        let user = account
            .and_then(|read| read.value.as_ref().ok())
            .cloned()
            .flatten();
        let registration = snapshot.registration.get(id);
        let details = registration
            .and_then(|read| read.value.as_ref().ok())
            .cloned()
            .flatten();
        let roles = roles_of(id);
        let templates_of = |tenant_wide_only: bool, active_only: bool| -> BTreeSet<String> {
            holdings
                .iter()
                .filter(|holding| {
                    holding.principal_id == *id
                        && (holding.scope == Scope::Tenant || !tenant_wide_only)
                        && (holding.active || !active_only)
                })
                .map(|holding| template(snapshot, &holding.role_id))
                .collect()
        };
        let templates = Templates {
            held: templates_of(false, false),
            tenant_wide: templates_of(true, false),
            active: templates_of(true, true),
        };
        let capable = match &details {
            Some(details) if details.capable => Capability::Capable,
            Some(details) if details.registered => Capability::RegisteredNotCapable,
            Some(_) => Capability::NotRegistered,
            None => Capability::NotRead,
        };
        let (enforcement, enforced_by, policies) =
            enforcement(snapshot, id, &templates, templates_known);
        let enabled = user.as_ref().and_then(|user| user.enabled);
        let excluded = if enabled == Some(false) {
            Some(Exclusion::Disabled)
        } else if roles_read && roles.is_empty() {
            Some(Exclusion::NoRole)
        } else {
            None
        };
        // An account fails only once a privileged role it holds was observed.
        let outcome = if excluded.is_some() {
            AccountOutcome::Excluded
        } else if !roles.is_empty()
            && (capable == Capability::RegisteredNotCapable
                || capable == Capability::NotRegistered
                || enforcement == Enforcement::NotEnforced)
        {
            AccountOutcome::Failed
        } else if capable == Capability::Capable
            && enforcement == Enforcement::Enforced
            && enabled == Some(true)
            && !roles.is_empty()
        {
            AccountOutcome::Passed
        } else {
            AccountOutcome::InsufficientEvidence
        };
        if excluded.is_none() {
            capability.total += 1;
            enforced.total += 1;
            capability.satisfied += usize::from(capable == Capability::Capable);
            enforced.satisfied += usize::from(enforcement == Enforcement::Enforced);
            unread |= outcome == AccountOutcome::InsufficientEvidence;
        }
        accounts.push(AccountEvidence {
            object_id: id.clone(),
            display_name: user.as_ref().and_then(|user| user.display_name.clone()),
            user_principal_name: user
                .as_ref()
                .and_then(|user| user.user_principal_name.clone()),
            enabled,
            roles,
            capability: capable,
            registered: details.as_ref().map(|details| details.registered),
            methods: details.map(|details| details.methods).unwrap_or_default(),
            enforcement,
            enforced_by,
            policies,
            outcome,
            excluded,
            account_observed_at: account.map_or(roles_observed_at, |read| read.observed_at),
            roles_observed_at,
            registration_observed_at: registration
                .map_or(roles_observed_at, |read| read.observed_at),
            enforcement_observed_at,
        });
    }
    // Guests, service principals, excluded accounts, and unselected member accounts are listed,
    // not evaluated.
    let mut others: BTreeMap<String, HolderEvidence> = BTreeMap::new();
    for holding in &holdings {
        if holding.kind == PrincipalKind::Group
            || (expected.contains(&holding.principal_id)
                && !not_member(holding.principal_id.as_str()))
        {
            continue;
        }
        let user = user_of(holding.principal_id.as_str());
        let guest = user.is_some_and(|user| user.guest);
        let exclusion = if holding.kind == PrincipalKind::ServicePrincipal || guest {
            None
        } else {
            active_exclusions
                .get(holding.principal_id.as_str())
                .copied()
        };
        let kind = match holding.kind {
            PrincipalKind::ServicePrincipal => HolderKind::ServicePrincipal,
            _ if guest => HolderKind::Guest,
            _ if exclusion.is_some() => HolderKind::Excluded,
            _ => HolderKind::NotSelected,
        };
        let holder = others
            .entry(holding.principal_id.clone())
            .or_insert_with(|| HolderEvidence {
                object_id: holding.principal_id.clone(),
                display_name: user
                    .and_then(|user| user.display_name.clone())
                    .or_else(|| holding.display_name.clone()),
                user_principal_name: user.and_then(|user| user.user_principal_name.clone()),
                enabled: user.and_then(|user| user.enabled),
                kind,
                roles: Vec::new(),
                exclusion: exclusion.cloned(),
            });
        let role = RoleHolding {
            role: role_name(snapshot, &holding.role_id),
            held: holding.held,
            scope: holding.scope,
            on_demand: !holding.active,
        };
        // A role held both ways is active now, so the two are one entry.
        match holder
            .roles
            .iter_mut()
            .find(|held| (&held.role, held.held, held.scope) == (&role.role, role.held, role.scope))
        {
            Some(held) => held.on_demand &= role.on_demand,
            None => holder.roles.push(role),
        }
    }
    // Every exclusion in force is listed, even when discovery was partial or it holds no role;
    // guests and service principals stay non-members rather than member exclusions.
    for exclusion in active_exclusions.values() {
        if not_member(exclusion.object_id.as_str()) {
            continue;
        }
        let user = user_of(exclusion.object_id.as_str());
        others
            .entry(exclusion.object_id.clone())
            .or_insert_with(|| HolderEvidence {
                object_id: exclusion.object_id.clone(),
                display_name: user.and_then(|user| user.display_name.clone()),
                user_principal_name: user.and_then(|user| user.user_principal_name.clone()),
                enabled: user.and_then(|user| user.enabled),
                kind: HolderKind::Excluded,
                roles: Vec::new(),
                exclusion: Some((*exclusion).clone()),
            });
    }
    // A guest in the roster (expected or excluded, active or expired) that holds no role is still
    // listed apart so non-member classification never drops when an exclusion expires.
    for id in expected.iter().chain(&excluded_ids) {
        if let Some(user) = user_of(id.as_str()).filter(|user| user.guest) {
            others.entry(id.clone()).or_insert_with(|| HolderEvidence {
                object_id: id.clone(),
                display_name: user.display_name.clone(),
                user_principal_name: user.user_principal_name.clone(),
                enabled: user.enabled,
                kind: HolderKind::Guest,
                roles: Vec::new(),
                exclusion: None,
            });
        }
    }
    let active_excluded_ids: BTreeSet<&str> = active_exclusions.keys().copied().collect();
    let discovered_members = others
        .values()
        .filter(|holder| {
            matches!(holder.kind, HolderKind::NotSelected | HolderKind::Excluded)
                && !holder.roles.is_empty()
        })
        .map(|holder| holder.object_id.as_str())
        .chain(
            expected
                .iter()
                .filter(|id| !not_member(id.as_str()) && !roles_of(id).is_empty())
                .map(String::as_str),
        );
    let mut differences = crate::admin_roster::timed_differences(
        expected.iter().map(String::as_str),
        &active_excluded_ids,
        discovered_members,
        roles_read,
    );
    // Guests and service principals in the roster (expected or excluded) are never evaluated and
    // always raise a difference (even when a role listing was incomplete) so coverage stays
    // partial until removed.
    differences.extend(
        expected
            .iter()
            .chain(&excluded_ids)
            .filter(|id| not_member(id.as_str()))
            .map(|id| Difference {
                user_id: id.clone(),
                kind: DifferenceKind::Removed,
            }),
    );
    crate::admin_roster::sort_and_dedup_differences(&mut differences);
    let observed = snapshot_observed(snapshot);
    let mut coverage = Coverage::complete();
    let refused = |coverage: Coverage, licensed: bool| {
        let coverage = coverage.and(observed, CoverageReason::MissingPermission);
        if licensed {
            coverage.and(observed, CoverageReason::OutOfLicence)
        } else {
            coverage
        }
    };
    let gap = |coverage: Coverage, error: SourceError, licensed: bool| match error {
        SourceError::Refused | SourceError::NoPrivilegedIdentityManagement => {
            refused(coverage, licensed)
        }
        error => coverage.and(observed, error.reason()),
    };
    for (read, licensed) in [
        (&snapshot.active.value.as_ref().err(), false),
        (&snapshot.eligible.value.as_ref().err(), true),
        (&snapshot.via_groups.value.as_ref().err(), false),
        (&snapshot.eligible_via_groups.value.as_ref().err(), true),
        (&snapshot.roles.value.as_ref().err(), false),
        (&snapshot.policies.value.as_ref().err(), true),
        (&snapshot.security_defaults.value.as_ref().err(), false),
    ] {
        if let Some(error) = read {
            coverage = gap(coverage, **error, licensed);
        }
    }
    for read in snapshot.users.values() {
        if let Err(error) = read.value {
            coverage = gap(coverage, error, false);
        }
    }
    for read in snapshot.registration.values() {
        match read.value {
            Err(error) => coverage = gap(coverage, error, true),
            // The report does not list an account it cannot describe, such as a disabled one.
            Ok(None) => {}
            Ok(Some(_)) => {}
        }
    }
    if !differences.is_empty() {
        coverage = coverage.and(observed, CoverageReason::UnconfirmedRoster);
    }
    let failed = accounts
        .iter()
        .any(|account| account.outcome == AccountOutcome::Failed);
    let outcome = if failed {
        Outcome::Failed
    } else if !unread
        && capability.total > 0
        && capability.satisfied == capability.total
        && enforced.satisfied == enforced.total
    {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    };
    let evidence = Evidence {
        capability,
        enforcement: enforced,
        security_defaults: snapshot.security_defaults.value.ok(),
        eligible_assignments: read_state(&snapshot.eligible),
        eligible_group_members: Some(read_state(&snapshot.eligible_via_groups)),
        registration_details: if snapshot
            .registration
            .values()
            .any(|read| read.value == Err(SourceError::Refused))
        {
            ReadState::Refused
        } else if snapshot
            .registration
            .values()
            .any(|read| read.value.is_err())
            || (snapshot.registration.is_empty() && !observed)
        {
            ReadState::Unread
        } else {
            ReadState::Read
        },
        conditional_access: read_state(&snapshot.policies),
        accounts,
        other_holders: others.into_values().collect(),
        differences,
        administrators_read_at: administrators_read_at(snapshot, &holdings),
    };
    (evidence, coverage, outcome)
}

/// How a role is held, as the receipt says it: the way, then the scope when it is not the
/// whole tenant.
fn held_text(holding: &RoleHolding) -> String {
    let held = match holding.held {
        Held::Active => "active",
        Held::Eligible => "eligible through Privileged Identity Management",
        Held::Group => "through a group",
    };
    match holding.scope {
        Scope::Tenant => held.to_owned(),
        Scope::AdministrativeUnit => format!("{held}, scoped to an administrative unit"),
        Scope::Object => format!("{held}, scoped to one directory object"),
        Scope::Other => format!("{held}, scoped to part of the directory"),
    }
}

fn observation(key: String, label: &str, detail: String, at: DateTime<Utc>) -> Observation {
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at: at,
    }
}

/// The first error of the reads behind one fact, if any.
fn first_error<'a, T: 'a>(reads: impl IntoIterator<Item = &'a Read<T>>) -> Option<SourceError> {
    reads
        .into_iter()
        .find_map(|read| read.value.as_ref().err().copied())
}

/// Why a fact was not observed: a refusal names the permission and any licence it needs; a run
/// that had no token asked nothing.
fn refusal(error: Option<SourceError>, permission: &str, licence: Option<&str>) -> String {
    match error {
        None => "Read".to_owned(),
        Some(SourceError::Refused | SourceError::NoPrivilegedIdentityManagement) => match licence {
            Some(licence) => format!(
                "Not observed: Microsoft Graph refused it. It needs {permission} and {licence}."
            ),
            None => format!("Not observed: Microsoft Graph refused it. It needs {permission}."),
        },
        Some(SourceError::Unauthorized) => {
            "Not observed: Microsoft Graph rejected the access token as expired or invalid."
                .to_owned()
        }
        Some(SourceError::NoToken) => {
            "Not observed: the app registration had no token, so Microsoft Graph was not asked."
                .to_owned()
        }
        Some(SourceError::ResponseTooLarge) => format!(
            "Not observed: {}",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        ),
        Some(_) => "Not observed: Microsoft Graph could not be read in full.".to_owned(),
    }
}

/// The receipt's facts: one observation per fact, each with the time it was read.
fn observations(snapshot: &Snapshot, evidence: &Evidence) -> Vec<Observation> {
    let observed = snapshot_observed(snapshot);
    let registration_detail = if snapshot.registration.is_empty() {
        if observed {
            "Not requested: no accounts in the roster.".to_owned()
        } else {
            match first_error([&snapshot.active]) {
                Some(SourceError::Refused) => {
                    "Not requested: no accounts in the roster.".to_owned()
                }
                Some(SourceError::NoToken) => {
                    "Not observed: the app registration had no token, so Microsoft Graph was not asked."
                        .to_owned()
                }
                Some(SourceError::Unauthorized) => {
                    "Not observed: Microsoft Graph rejected the access token as expired or invalid."
                        .to_owned()
                }
                Some(SourceError::ResponseTooLarge) => format!(
                    "Not observed: {}",
                    open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                ),
                Some(_) | None => {
                    "Not observed: Microsoft Graph could not be read in full.".to_owned()
                }
            }
        }
    } else {
        refusal(
            // A refusal of any account names the permission and the licence.
            first_error(
                snapshot
                    .registration
                    .values()
                    .filter(|read| read.value == Err(SourceError::Refused)),
            )
            .or_else(|| first_error(snapshot.registration.values())),
            AUDIT_LOG,
            Some(REGISTRATION_LICENCE),
        )
    };
    let mut facts = vec![
        observation(
            "eligible-assignments".into(),
            "Eligible assignments",
            refusal(
                first_error([&snapshot.eligible]),
                ROLE_ELIGIBILITY,
                Some(PIM_LICENCE),
            ),
            snapshot.eligible.observed_at,
        ),
        observation(
            "eligible-group-members".into(),
            "Eligible members of role-holding groups",
            refusal(
                first_error([&snapshot.eligible_via_groups]),
                GROUP_ELIGIBILITY,
                Some(PIM_LICENCE),
            ),
            snapshot.eligible_via_groups.observed_at,
        ),
        observation(
            "registration-details".into(),
            "Registration details",
            registration_detail,
            snapshot
                .registration
                .values()
                .map(|read| read.observed_at)
                .max()
                .unwrap_or(snapshot.eligible.observed_at),
        ),
        observation(
            "conditional-access".into(),
            "Conditional Access",
            refusal(
                first_error([&snapshot.policies]),
                POLICIES,
                Some(CONDITIONAL_ACCESS_LICENCE),
            ),
            snapshot.policies.observed_at,
        ),
        observation(
            "security-defaults".into(),
            "Security defaults",
            match evidence.security_defaults {
                Some(true) => "On".into(),
                Some(false) => "Off".into(),
                None => refusal(first_error([&snapshot.security_defaults]), POLICIES, None),
            },
            snapshot.security_defaults.observed_at,
        ),
    ];
    for account in &evidence.accounts {
        let id = &account.object_id;
        let roles = account
            .roles
            .iter()
            .map(|role| format!("{} ({})", role.role, held_text(role)))
            .collect::<Vec<_>>()
            .join(", ");
        facts.push(observation(
            format!("account:{id}:enabled"),
            "Account enabled",
            match account.enabled {
                Some(true) => "Enabled".into(),
                Some(false) => "Disabled, so it is excluded".into(),
                None => "Not observed".into(),
            },
            account.account_observed_at,
        ));
        facts.push(observation(
            format!("account:{id}:roles"),
            "Directory roles",
            if roles.is_empty() {
                "None observed".into()
            } else {
                roles
            },
            account.roles_observed_at,
        ));
        facts.push(observation(
            format!("account:{id}:registration"),
            "Registration details",
            match account.capability {
                Capability::NotRead => "Not observed".into(),
                capability => format!(
                    "MFA capable: {}; MFA registered: {}; methods: {}",
                    capability == Capability::Capable,
                    account.registered.unwrap_or(false),
                    if account.methods.is_empty() {
                        "none".to_owned()
                    } else {
                        account.methods.join(", ")
                    }
                ),
            },
            account.registration_observed_at,
        ));
        facts.push(observation(
            format!("account:{id}:enforcement"),
            "MFA enforcement",
            match (account.enforcement, account.enforced_by) {
                (Enforcement::Enforced, Some(EnforcementSource::SecurityDefaults)) => {
                    "Enforced by security defaults".into()
                }
                (Enforcement::Enforced, _) => format!(
                    "Enforced by Conditional Access: {}",
                    account.policies.join(", ")
                ),
                (Enforcement::NotEnforced, _) => "Not enforced".into(),
                (Enforcement::NotDetermined, _) if !account.policies.is_empty() => format!(
                    "Not determined: Conditional Access leaves it open: {}",
                    account.policies.join(", ")
                ),
                (Enforcement::NotDetermined, _) => "Not determined".into(),
            },
            account.enforcement_observed_at,
        ));
    }
    for holder in &evidence.other_holders {
        let kind = match holder.kind {
            HolderKind::Guest => "Guest, not evaluated",
            HolderKind::ServicePrincipal => "Service principal, not evaluated",
            HolderKind::NotSelected => "Not selected, not evaluated",
            HolderKind::Excluded => "Excluded, not evaluated",
        };
        // A selected guest or excluded account that holds no role is listed too; a receipt fact
        // is never empty.
        let roles = holder
            .roles
            .iter()
            .map(|role| format!("{} ({})", role.role, held_text(role)))
            .collect::<Vec<_>>()
            .join(", ");
        let roles_text = if roles.is_empty() {
            "None observed".to_owned()
        } else {
            roles
        };
        let detail = match (&holder.kind, &holder.exclusion) {
            (HolderKind::Excluded, Some(exclusion)) => {
                format!(
                    "Excluded until {}: {}; {roles_text}",
                    exclusion.expires_on, exclusion.reason
                )
            }
            _ => roles_text,
        };
        facts.push(observation(
            format!("holder:{}", holder.object_id),
            kind,
            detail,
            snapshot.active.observed_at,
        ));
    }
    facts
}

/// Attach only a complete set, after fitting observations so names never displace evidence.
/// Each is matched by the same normalized identifier as the observations, and named by what the
/// tenant calls it when the run read a name.
pub(super) fn name_failures<'a>(
    check: CheckResult,
    config: &Config,
    kind: &str,
    failures: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> CheckResult {
    if check.outcome() != Outcome::Failed
        || check.collection().coverage.state() != CoverageState::Complete
    {
        return check;
    }
    let mut resources = Vec::new();
    for (id, name) in failures {
        if resources.len() == FAILING_RESOURCES_MAX
            || id.trim().is_empty()
            || id.chars().any(char::is_control)
            || id.chars().count() + kind.len() + 1 > 256
        {
            return check;
        }
        resources.push(FailingResource::named_or_id(
            format!("{kind}/{id}"),
            name,
            id,
        ));
    }
    portable::without_unfit_resources(
        &config.workspace,
        check.with_failing_resources(Some(resources)),
    )
}

/// The run's one check for the tenant, with the evidence it was decided on, evaluated against the
/// workspace's confirmed roster and exclusions.
pub fn result_with_roster(
    snapshot: &Snapshot,
    config: &Config,
    decisions: &roster::Decisions,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, Evidence) {
    let (evidence, coverage, outcome) = evaluate_with_roster(snapshot, decisions, finished_at);
    // The description says what the stored result says: a pass on partial coverage is stored
    // as insufficient evidence.
    let description = match settle(&coverage, outcome) {
        Outcome::Passed => PASSED,
        Outcome::Failed => FAILED,
        _ => INSUFFICIENT,
    };
    let requested_scope = std::iter::once(config.tenant_id.clone())
        .chain(decisions.expected())
        .collect();
    let collection = Collection {
        rule: RULE,
        target: Target {
            id: config.tenant_id.clone(),
            name: config.tenant_id.clone(),
        },
        run: CollectionRun {
            requested_scope,
            window_from: None,
            as_of: finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    };
    let check = CheckResult::new(
        collection,
        outcome,
        observations(snapshot, &evidence),
        description.to_owned(),
    );
    let complete = evidence.accounts.iter().all(|account| {
        account.outcome == AccountOutcome::Excluded
            || (account.enabled.is_some()
                && account.capability != Capability::NotRead
                && account.enforcement != Enforcement::NotDetermined
                && account.outcome != AccountOutcome::InsufficientEvidence)
    });
    let failed = evidence
        .accounts
        .iter()
        .filter(|account| account.outcome == AccountOutcome::Failed)
        .map(|account| {
            (
                account.object_id.as_str(),
                account
                    .user_principal_name
                    .as_deref()
                    .or(account.display_name.as_deref()),
            )
        });
    let check = if complete {
        name_failures(check, config, "user", failed)
    } else {
        check
    };
    (check, evidence)
}

/// The run's one check for the tenant, with the evidence it was decided on.
#[cfg(any(test, feature = "test-support"))]
pub fn result(
    snapshot: &Snapshot,
    config: &Config,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, Evidence) {
    result_with_roster(
        snapshot,
        config,
        &roster::from_accounts(config.legacy_accounts().unwrap_or(&[])),
        started_at,
        finished_at,
    )
}

/// Persisted Entra run metadata (`checks` + `connector_check_records`) paired with
/// `entra_runs.evidence`, readable through `connector_contract::identity_evidence` when
/// reconstructing a stored run from PostgreSQL (for example in IAN-72).
#[derive(Clone, Copy, Debug)]
pub struct StoredReceipt<'a> {
    pub target_id: &'a str,
    pub rule_version: &'a str,
    pub observed_at: DateTime<Utc>,
    pub outcome: identity_evidence::Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: &'a [CoverageReason],
    pub evidence: &'a Evidence,
}

impl CheckIdentityEvidence for Evidence {
    fn identity_receipt(&self, check: &CheckResult) -> IdentityReceipt {
        let collection = check.collection();
        StoredReceipt {
            target_id: &collection.target.id,
            rule_version: collection.rule.version,
            observed_at: collection.run.as_of,
            outcome: identity_evidence::Outcome::from_contract(check.outcome()),
            coverage: collection.coverage.state(),
            coverage_reasons: collection.coverage.reasons(),
            evidence: self,
        }
        .identity_receipt()
    }
}

impl IdentityEvidence for StoredReceipt<'_> {
    fn identity_receipt(&self) -> IdentityReceipt {
        let mut accounts: Vec<AccountObservation> = self
            .evidence
            .accounts
            .iter()
            .map(|account| {
                let standing = match account.excluded {
                    Some(Exclusion::Disabled) => AccountStanding::Inactive,
                    Some(Exclusion::NoRole) => AccountStanding::Excluded,
                    None => AccountStanding::Evaluated,
                };
                let roles = account
                    .roles
                    .iter()
                    .map(|holding| holding.role.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let mfa_methods = account
                    .methods
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let evaluated = account.excluded.is_none();
                AccountObservation {
                    account_id: account.object_id.clone(),
                    login: account.user_principal_name.clone(),
                    display_name: account.display_name.clone(),
                    active: account.enabled,
                    standing,
                    roles,
                    mfa_methods,
                    enrollment: evaluated.then(|| account.capability.enrollment()),
                    enforcement: evaluated.then(|| account.enforcement.shared()),
                    outcome: account.outcome,
                    observed_at: account
                        .account_observed_at
                        .max(account.roles_observed_at)
                        .max(account.registration_observed_at)
                        .max(account.enforcement_observed_at),
                }
            })
            .chain(self.evidence.other_holders.iter().map(|holder| {
                let standing = match holder.kind {
                    HolderKind::NotSelected => AccountStanding::OutsideRoster,
                    HolderKind::Guest | HolderKind::ServicePrincipal | HolderKind::Excluded => {
                        AccountStanding::Excluded
                    }
                };
                let roles = holder
                    .roles
                    .iter()
                    .map(|holding| holding.role.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                AccountObservation {
                    account_id: holder.object_id.clone(),
                    login: holder.user_principal_name.clone(),
                    display_name: holder.display_name.clone(),
                    active: None,
                    standing,
                    roles,
                    mfa_methods: Vec::new(),
                    enrollment: None,
                    enforcement: None,
                    outcome: AccountOutcome::Excluded,
                    observed_at: self.observed_at,
                }
            }))
            .collect();
        accounts.sort_by(|a, b| a.account_id.cmp(&b.account_id));

        let differences: Vec<Difference> = if !self.evidence.differences.is_empty() {
            self.evidence.differences.clone()
        } else {
            self.evidence.derived_differences()
        };

        IdentityReceipt {
            provider: Provider::Entra,
            target_id: self.target_id.to_owned(),
            rule_version: self.rule_version.to_owned(),
            observed_at: self.observed_at,
            outcome: self.outcome,
            coverage: self.coverage,
            coverage_reasons: self.coverage_reasons.to_vec(),
            enrollment: self.evidence.capability,
            enforcement: self.evidence.enforcement,
            accounts,
            differences,
        }
    }
}
