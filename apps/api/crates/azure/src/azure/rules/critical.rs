//! The 6 critical Azure tests added for IAN-219: subscription Owner count limit, no guest
//! holding Owner, no disabled account keeping a role assignment, no network security group
//! open to all ports from the Internet, Azure SQL server auditing, and Azure SQL database
//! transparent data encryption.
//!
//! ARM checks read through the built-in Reader role (`*/read`). The two Microsoft Graph checks
//! (`azure-rbac-no-guest-owners` and `azure-rbac-no-disabled-accounts`) also require Microsoft
//! Graph application permission `User.Read.All` with tenant admin consent.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use super::{Evaluation, NSG_READ, SQL_SERVERS_READ, properties, rule, strings, version};
use crate::{
    azure::{
        Parameters,
        collect::{GraphUser, Snapshot, is_tenant_wide_graph_error, resource_name},
        source::SourceError,
    },
    connector_contract::{Outcome, RuleIdentity, catalog::CatalogRule},
};

/// Microsoft Graph application permission required to read user profile properties (`userType`,
/// external B2B properties, and `accountEnabled`).
pub const GRAPH_USER_READ_ALL: &str = "User.Read.All";

const ROLE_ASSIGNMENTS_READ: &str = "Microsoft.Authorization/roleAssignments/read";
const ROLE_DEFINITIONS_READ: &str = "Microsoft.Authorization/roleDefinitions/read";
const SQL_AUDITING_READ: &str = "Microsoft.Sql/servers/auditingSettings/read";
const SQL_DATABASES_READ: &str = "Microsoft.Sql/servers/databases/read";
const SQL_TDE_READ: &str = "Microsoft.Sql/servers/databases/transparentDataEncryption/read";

pub const RBAC_OWNER_COUNT_MAX: RuleIdentity = rule(
    "azure-rbac-owner-count-max",
    "azure-rbac-owner-count-max@1",
    &[ROLE_ASSIGNMENTS_READ, ROLE_DEFINITIONS_READ],
    "Subscription Owner count within limit",
    "Each subscription keeps its Owner role assignments within the configured maximum.",
);

pub const RBAC_NO_GUEST_OWNERS: RuleIdentity = rule(
    "azure-rbac-no-guest-owners",
    "azure-rbac-no-guest-owners@1",
    &[
        ROLE_ASSIGNMENTS_READ,
        ROLE_DEFINITIONS_READ,
        GRAPH_USER_READ_ALL,
    ],
    "No guest holds Owner",
    "No guest or external account holds Owner on a subscription or resource.",
);

pub const RBAC_NO_DISABLED_ACCOUNTS: RuleIdentity = rule(
    "azure-rbac-no-disabled-accounts",
    "azure-rbac-no-disabled-accounts@1",
    &[ROLE_ASSIGNMENTS_READ, GRAPH_USER_READ_ALL],
    "No disabled account holds a role",
    "No sign-in-blocked (disabled) account keeps a role assignment on a subscription or resource.",
);

pub const NSG_NO_ALL_PORTS: RuleIdentity = rule(
    "azure-nsg-no-all-ports-from-internet",
    "azure-nsg-no-all-ports-from-internet@1",
    &[NSG_READ],
    "No all-ports access from the Internet",
    "No network security group allows all ports from the Internet.",
);

pub const SQL_AUDITING_ENABLED: RuleIdentity = rule(
    "azure-sql-auditing-enabled",
    "azure-sql-auditing-enabled@1",
    &[SQL_SERVERS_READ, SQL_AUDITING_READ],
    "SQL server auditing enabled",
    "Auditing is enabled on every Azure SQL server.",
);

pub const SQL_TDE_ENABLED: RuleIdentity = rule(
    "azure-sql-tde-enabled",
    "azure-sql-tde-enabled@1",
    &[SQL_SERVERS_READ, SQL_DATABASES_READ, SQL_TDE_READ],
    "SQL database encryption enabled",
    "Transparent data encryption is on for every SQL database.",
);

/// The 6 critical Azure rules added for IAN-219.
pub const RULES: [RuleIdentity; 6] = [
    RBAC_OWNER_COUNT_MAX,
    RBAC_NO_GUEST_OWNERS,
    RBAC_NO_DISABLED_ACCOUNTS,
    NSG_NO_ALL_PORTS,
    SQL_AUDITING_ENABLED,
    SQL_TDE_ENABLED,
];

pub const CATALOG_RBAC_OWNER_COUNT_MAX: CatalogRule = CatalogRule {
    rule: RBAC_OWNER_COUNT_MAX,
    resource_scope: "Subscription-scoped and inherited Azure RBAC Owner role assignments in each configured Azure subscription.",
    how_to_fix: "Remove excess Owner role assignments in the subscription's Access control (IAM) blade or move eligible administrators behind Privileged Identity Management so active Owners stay within the configured maximum (default 3, configured with OPEN_COMPLIANCE_AZURE_MAX_SUBSCRIPTION_OWNERS). When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        RBAC_OWNER_COUNT_MAX,
        "Lists Azure RBAC role assignments at or above the subscription scope ($filter=atScope()) and resolves the built-in Owner role definition by name. Counts distinct principalId values assigned Owner; a group counts as one principal and eligible (PIM) assignments are not returned by Role Assignments - List. The maximum count is an operator parameter, by default 3.",
        "The built-in Owner role definition is resolved and the number of distinct principals holding Owner at or above the subscription scope is at or below the configured maximum.",
        "More distinct principals hold Owner at or above the subscription scope than the configured maximum; each Owner assignment and the total count are listed.",
        "The built-in Owner role definition could not be resolved, an Owner assignment omits its principalId, or a subscription or role listing could not be read in full (403 AuthorizationFailed, another tenant, not Enabled, rate limiting, or an incomplete listing). The result names what was not read and does not pass.",
    )],
};

pub const CATALOG_RBAC_NO_GUEST_OWNERS: CatalogRule = CatalogRule {
    rule: RBAC_NO_GUEST_OWNERS,
    resource_scope: "Owner Azure RBAC role assignments at, above, and inside each configured subscription (including resource groups and individual resources) and their Microsoft Entra ID user profiles.",
    how_to_fix: "Remove Owner role assignments from listed guest or external accounts in Access control (IAM). When evidence is insufficient, assign the connector's identity Reader on the subscription and grant Microsoft Graph application permission User.Read.All with tenant admin consent using deploy/azure/setup-read-only.sh, then choose Verify connection and Run now. Verify connection and Setup check validate both Azure Resource Manager subscription permissions and Microsoft Graph User.Read.All admin consent; Microsoft Entra ID GroupMember.ReadBasic.All is checked when the tests run.",
    versions: &[version(
        RBAC_NO_GUEST_OWNERS,
        "Lists all Azure RBAC role assignments applying to each configured subscription (at, above, and inside the subscription, including resource groups and individual resources), resolves the built-in Owner role definition, and reads Microsoft Entra ID user profile properties (userType, userPrincipalName, externalUserState, creationType, and identities) from Microsoft Graph for each User holding Owner using application permission User.Read.All. Groups and service principals are recorded without expanding group membership.",
        "Every User principal holding Owner is an internal Member account in Microsoft Graph with no external B2B indicators (or no User holds Owner), with complete ARM and Microsoft Graph reads.",
        "At least one User principal holding Owner reports userType Guest or carries external B2B properties documented by Microsoft Entra External ID (such as #EXT# in userPrincipalName, externalUserState, creationType Invitation or SelfServiceSignUp, or an external identity provider issuer) even with userType Member; each guest or external Owner, reason, and assignment scope are listed.",
        "Microsoft Graph application permission User.Read.All with admin consent is missing (403), a User Owner was deleted or not found in Graph (404), Graph or ARM credentials expired, requests were rate-limited, userType or principalType was omitted, the built-in Owner role definition could not be resolved, or a listing ended before its last page. Re-run deploy/azure/setup-read-only.sh to grant User.Read.All with admin consent and Reader on the subscription.",
    )],
};

pub const CATALOG_RBAC_NO_DISABLED_ACCOUNTS: CatalogRule = CatalogRule {
    rule: RBAC_NO_DISABLED_ACCOUNTS,
    resource_scope: "Azure RBAC role assignments at, above, and inside each configured subscription (including resource groups and individual resources) for user accounts and their Microsoft Entra ID sign-in status.",
    how_to_fix: "Remove Azure RBAC role assignments from listed sign-in-blocked (disabled) accounts in Access control (IAM). When evidence is insufficient, assign the connector's identity Reader on the subscription and grant Microsoft Graph application permission User.Read.All with tenant admin consent using deploy/azure/setup-read-only.sh, then choose Verify connection and Run now. Verify connection and Setup check validate both Azure Resource Manager subscription permissions and Microsoft Graph User.Read.All admin consent; Microsoft Entra ID GroupMember.ReadBasic.All is checked when the tests run.",
    versions: &[version(
        RBAC_NO_DISABLED_ACCOUNTS,
        "Lists all Azure RBAC role assignments applying to each configured subscription (at, above, and inside the subscription, including resource groups and individual resources) and reads accountEnabled from Microsoft Graph for each assigned User principal using application permission User.Read.All.",
        "Every assigned User principal reports accountEnabled true in Microsoft Graph (or no User holds a role assignment), with complete ARM and Microsoft Graph reads.",
        "At least one assigned User principal reports accountEnabled false in Microsoft Graph; each disabled account, role, and assignment scope are listed.",
        "Microsoft Graph application permission User.Read.All with admin consent is missing (403), an assigned user was deleted or not found in Graph (404), Graph or ARM credentials expired, requests were rate-limited, accountEnabled or principalType was omitted, or a listing ended before its last page. Re-run deploy/azure/setup-read-only.sh to grant User.Read.All with admin consent and Reader on the subscription.",
    )],
};

pub const CATALOG_NSG_NO_ALL_PORTS: CatalogRule = CatalogRule {
    rule: NSG_NO_ALL_PORTS,
    resource_scope: "Network security groups of each configured Azure subscription.",
    how_to_fix: "Remove or narrow the listed inbound rules so only required ports and trusted source addresses are permitted. When evidence is insufficient, set OPEN_COMPLIANCE_AZURE_INTERNET_SOURCES if emptied and assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        NSG_NO_ALL_PORTS,
        "Evaluates every inbound Allow rule of every network security group, including the default rules, whose protocol carries ports (*, Tcp or Udp) for a source in the Internet source prefixes (by default *, Internet and 0.0.0.0/0, case ignored) and destination port ranges covering all ports (* or 1-65535, including 0-65535 and merged split ranges). Rule priority is not modelled: a matching Allow rule is reported even if a higher-priority Deny rule covers the same traffic.",
        "No network security group has an inbound Allow rule from an Internet source covering all ports.",
        "At least one network security group has an inbound Allow rule from an Internet source covering all ports; each group, rule, priority, protocol, sources, ports and attached subnets or network interfaces are listed.",
        "The internetSourcePrefixes operator parameter is empty, or the subscription could not be read: the identity lacks Reader there (403 AuthorizationFailed), it belongs to another tenant, it is not Enabled, Azure limited requests, or a listing ended before its last page. The result does not pass.",
    )],
};

pub const CATALOG_SQL_AUDITING_ENABLED: CatalogRule = CatalogRule {
    rule: SQL_AUDITING_ENABLED,
    resource_scope: "Azure SQL servers and their default server auditing settings in each configured Azure subscription.",
    how_to_fix: "Enable auditing on each listed Azure SQL server to a Log Analytics workspace, Event Hub or storage account. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        SQL_AUDITING_ENABLED,
        "Lists every Azure SQL server in the subscription and reads its default auditing setting (auditingSettings/default), checking properties.state without recording any storage account access key or query string.",
        "Every Azure SQL server reports auditing state Enabled.",
        "At least one Azure SQL server reports auditing state Disabled; each server is listed.",
        "A server's auditing state was omitted or unrecognised, or a server or auditing read failed (403 AuthorizationFailed, another tenant, not Enabled, rate limiting, or an incomplete listing). The result names what was not read and does not pass.",
    )],
};

pub const CATALOG_SQL_TDE_ENABLED: CatalogRule = CatalogRule {
    rule: SQL_TDE_ENABLED,
    resource_scope: "User databases (excluding master) on Azure SQL servers and their transparent data encryption settings in each configured Azure subscription.",
    how_to_fix: "Enable Transparent Data Encryption (TDE) on each listed Azure SQL database. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        SQL_TDE_ENABLED,
        "Lists every Azure SQL server and its databases, skips the system master database, and reads transparentDataEncryption/current for each user database.",
        "Every user Azure SQL database reports transparent data encryption state Enabled.",
        "At least one user Azure SQL database reports transparent data encryption state Disabled; each database is listed.",
        "A database's TDE state was omitted or unrecognised, or a server, database or TDE read failed (403 AuthorizationFailed, another tenant, not Enabled, rate limiting, or an incomplete listing). The result names what was not read and does not pass.",
    )],
};

pub const CATALOG: [CatalogRule; 6] = [
    CATALOG_RBAC_OWNER_COUNT_MAX,
    CATALOG_RBAC_NO_GUEST_OWNERS,
    CATALOG_RBAC_NO_DISABLED_ACCOUNTS,
    CATALOG_NSG_NO_ALL_PORTS,
    CATALOG_SQL_AUDITING_ENABLED,
    CATALOG_SQL_TDE_ENABLED,
];

fn checked_inc(count: &mut usize) -> bool {
    match count.checked_add(1) {
        Some(next) => {
            *count = next;
            true
        }
        None => false,
    }
}

fn normalize(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

struct OwnerRoleMatcher {
    ids: HashSet<String>,
    names: HashSet<String>,
}

impl OwnerRoleMatcher {
    /// Resolves built-in `Owner` role definitions from ARM role definitions.
    fn resolve(role_definitions: &[Value]) -> Self {
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for def in role_definitions {
            let props = properties(def);
            let is_owner = props["roleName"]
                .as_str()
                .map(str::trim)
                .is_some_and(|name| name.eq_ignore_ascii_case("Owner"));
            let is_built_in = props["type"]
                .as_str()
                .is_none_or(|kind| kind.trim().eq_ignore_ascii_case("BuiltInRole"));
            if !is_owner || !is_built_in {
                continue;
            }
            if let Some(id) = def["id"]
                .as_str()
                .map(|raw| normalize(raw).trim_end_matches('/').to_owned())
                .filter(|s| !s.is_empty())
            {
                if let Some(tail) = id.rsplit('/').next().filter(|s| !s.is_empty()) {
                    names.insert(tail.to_owned());
                }
                ids.insert(id);
            }
            if let Some(name) = def["name"]
                .as_str()
                .map(normalize)
                .filter(|s| !s.is_empty())
            {
                names.insert(name);
            }
        }
        Self { ids, names }
    }

    fn is_empty(&self) -> bool {
        self.ids.is_empty() && self.names.is_empty()
    }

    /// Matches the built-in `Owner` role definition across subscription-scoped, provider-root
    /// (`/providers/Microsoft.Authorization/roleDefinitions/{guid}`), resource-group-scoped, and
    /// resource-scoped `roleDefinitionId` forms.
    fn matches(&self, role_definition_id: &str) -> bool {
        let norm = normalize(role_definition_id);
        let trimmed = norm.trim_end_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        if self.ids.contains(trimmed) {
            return true;
        }
        trimmed
            .rsplit('/')
            .next()
            .filter(|tail| !tail.is_empty())
            .is_some_and(|tail| self.names.contains(tail))
    }
}

fn role_name_map(role_definitions: &[Value]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for def in role_definitions {
        let Some(role_name) = properties(def)["roleName"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if let Some(id) = def["id"].as_str().map(normalize).filter(|s| !s.is_empty()) {
            if let Some(tail) = id.rsplit('/').next().filter(|s| !s.is_empty()) {
                map.entry(tail.to_owned())
                    .or_insert_with(|| role_name.to_owned());
            }
            map.insert(id, role_name.to_owned());
        }
        if let Some(name) = def["name"]
            .as_str()
            .map(normalize)
            .filter(|s| !s.is_empty())
        {
            map.entry(name).or_insert_with(|| role_name.to_owned());
        }
    }
    map
}

fn resolve_role_label<'a>(role_def_id: &'a str, map: &'a HashMap<String, String>) -> &'a str {
    let norm = normalize(role_def_id);
    if let Some(name) = map.get(&norm) {
        return name.as_str();
    }
    if let Some(tail) = norm.rsplit('/').next()
        && let Some(name) = map.get(tail)
    {
        return name.as_str();
    }
    let trimmed = role_def_id.trim();
    if trimmed.is_empty() {
        "unknown role"
    } else {
        trimmed
    }
}

/// External B2B account indicators documented by Microsoft Entra External ID:
/// https://learn.microsoft.com/en-us/entra/external-id/user-properties
///
/// An external B2B collaboration user can have `userType` set to `Member` (for example in
/// multi-tenant organizations or after converting a guest to a member) while still carrying
/// `#EXT#` in `userPrincipalName`, a non-empty `externalUserState` (`Accepted` or
/// `PendingAcceptance`), `creationType` `Invitation` or `SelfServiceSignUp`, or an external
/// B2B identity provider issuer in `identities`.
fn external_user_reasons(user: &GraphUser) -> Vec<String> {
    let mut reasons = Vec::new();
    if let Some(upn) = user
        .user_principal_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && upn.to_ascii_uppercase().contains("#EXT#")
    {
        reasons.push("userPrincipalName contains #EXT#".to_owned());
    }
    if let Some(state) = user
        .external_user_state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        reasons.push(format!("externalUserState is {state}"));
    }
    if let Some(creation_type) = user
        .creation_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && (creation_type.eq_ignore_ascii_case("Invitation")
            || creation_type.eq_ignore_ascii_case("SelfServiceSignUp"))
    {
        reasons.push(format!("creationType is {creation_type}"));
    }
    let mut external_issuers: BTreeSet<String> = BTreeSet::new();
    for identity in &user.identities {
        let is_local_upn = identity
            .sign_in_type
            .as_deref()
            .map(str::trim)
            .is_some_and(|sit| sit.eq_ignore_ascii_case("userPrincipalName"));
        if is_local_upn {
            continue;
        }
        let Some(issuer) = identity
            .issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let is_external_issuer = issuer.eq_ignore_ascii_case("ExternalAzureAD")
            || issuer.eq_ignore_ascii_case("MicrosoftAccount")
            || issuer.eq_ignore_ascii_case("Microsoft account")
            || issuer.eq_ignore_ascii_case("google.com")
            || issuer.eq_ignore_ascii_case("facebook.com")
            || issuer.eq_ignore_ascii_case("mail");
        if is_external_issuer {
            external_issuers.insert(issuer.to_owned());
        }
    }
    if !external_issuers.is_empty() {
        let joined: Vec<&str> = external_issuers.iter().map(String::as_str).collect();
        reasons.push(format!("external identity issuer ({})", joined.join(", ")));
    }
    reasons
}

fn describe_graph_user_error(principal_id: &str, err: SourceError) -> String {
    match err {
        SourceError::PermissionDenied => format!(
            "Microsoft Graph refused to read user {principal_id}: application permission {GRAPH_USER_READ_ALL} with admin consent is missing."
        ),
        SourceError::NotFound => format!(
            "Microsoft Graph returned 404 Not Found for user {principal_id} (the account was deleted or not found)."
        ),
        SourceError::CredentialExpired => format!(
            "Microsoft Graph rejected the credential while reading user {principal_id}: the token expired or was invalid."
        ),
        SourceError::RateLimited => format!(
            "Microsoft Graph rate-limited the request while reading user {principal_id} (RateLimit / HTTP 429)."
        ),
        SourceError::PaginationGap => format!(
            "Microsoft Graph returned an incomplete response while reading user {principal_id}."
        ),
        SourceError::ProviderNotRegistered | SourceError::Unavailable => format!(
            "Microsoft Graph could not be reached or returned an unexpected response while reading user {principal_id}."
        ),
        SourceError::ResponseTooLarge => format!(
            "Microsoft Graph could not read user {principal_id}: {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

struct TenantGraphGap {
    error: SourceError,
    first_principal: String,
    affected_users: BTreeSet<String>,
}

fn record_tenant_gap(gaps: &mut Vec<TenantGraphGap>, error: SourceError, principal_id: &str) {
    if let Some(existing) = gaps.iter_mut().find(|gap| gap.error == error) {
        existing.affected_users.insert(principal_id.to_owned());
    } else {
        let mut affected_users = BTreeSet::new();
        affected_users.insert(principal_id.to_owned());
        gaps.push(TenantGraphGap {
            error,
            first_principal: principal_id.to_owned(),
            affected_users,
        });
    }
}

fn flush_tenant_gaps(eval: &mut Evaluation, gaps: Vec<TenantGraphGap>, any_graph_read: bool) {
    for gap in gaps {
        let count = gap.affected_users.len();
        let first = &gap.first_principal;
        let (key, detail) = match gap.error {
            SourceError::PermissionDenied => (
                "gap-graph-permission-denied".to_owned(),
                if count == 1 {
                    format!(
                        "Microsoft Graph refused to read user {first}: application permission {GRAPH_USER_READ_ALL} with admin consent is missing."
                    )
                } else {
                    format!(
                        "Microsoft Graph refused to read {count} user profile(s) (first seen on {first}): application permission {GRAPH_USER_READ_ALL} with admin consent is missing."
                    )
                },
            ),
            SourceError::CredentialExpired => (
                "gap-graph-credential-expired".to_owned(),
                if count == 1 {
                    format!(
                        "Microsoft Graph rejected the credential while reading user {first}: the token expired or was invalid."
                    )
                } else {
                    format!(
                        "Microsoft Graph rejected the credential while reading {count} user profile(s) (first seen on {first}): the token expired or was invalid."
                    )
                },
            ),
            SourceError::RateLimited => (
                "gap-graph-rate-limited".to_owned(),
                if count == 1 {
                    format!(
                        "Microsoft Graph rate-limited the request while reading user {first} (RateLimit / HTTP 429)."
                    )
                } else {
                    format!(
                        "Microsoft Graph rate-limited user profile reads affecting {count} user(s) (first seen on {first}; RateLimit / HTTP 429)."
                    )
                },
            ),
            other => (
                format!("gap-graph-user-{first}"),
                describe_graph_user_error(first, other),
            ),
        };
        eval.partial_gap(gap.error, any_graph_read, key, detail);
    }
}

fn assignment_discriminator(assignment: &Value) -> String {
    assignment["name"]
        .as_str()
        .map(normalize)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "assignment".to_owned())
}

fn rbac_owner_count_max(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.subscription_role_assignments, "role assignments");
    eval.gap(&snapshot.role_definitions, "role definitions");

    let owners = OwnerRoleMatcher::resolve(&snapshot.role_definitions.items);
    if owners.is_empty() {
        eval.undecided();
        eval.fact(
            "owner-role-unresolved".to_owned(),
            "Owner role definition not resolved",
            "The built-in Owner role definition could not be resolved from Azure RBAC role definitions, so subscription Owners could not be counted.".to_owned(),
        );
        return eval;
    }

    let mut distinct_principals: BTreeSet<String> = BTreeSet::new();
    let mut distinct_count: usize = 0;
    let mut count_overflow = false;

    for (idx, assignment) in snapshot
        .subscription_role_assignments
        .items
        .iter()
        .enumerate()
    {
        let props = properties(assignment);
        let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
        if !owners.matches(role_def_id) {
            continue;
        }
        let assign_disc = assignment_discriminator(assignment);
        let obs_key = format!("owner-{idx}-{assign_disc}");
        let assignment_id = assignment["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                assignment["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("unknown");
        let principal_id = props["principalId"]
            .as_str()
            .map(normalize)
            .unwrap_or_default();
        let principal_type = props["principalType"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let scope = props["scope"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let created_on = props["createdOn"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("not reported");

        if principal_id.is_empty() {
            eval.undecided();
            eval.trimmable_fact(
                obs_key,
                "Owner assignment",
                format!(
                    "Assignment {assignment_id} at scope {scope} omitted principalId, so distinct Owners could not be counted."
                ),
            );
            continue;
        }

        if distinct_principals.insert(principal_id.clone()) {
            match distinct_count.checked_add(1) {
                Some(next) => distinct_count = next,
                None => {
                    count_overflow = true;
                    eval.undecided();
                }
            }
        }

        eval.trimmable_fact(
            obs_key,
            "Owner assignment",
            format!(
                "Assignment {assignment_id}: principal {principal_id} ({principal_type}) at scope {scope}, created {created_on}."
            ),
        );
    }

    let max_owners = parameters.max_subscription_owners;
    let exceeds_max = match usize::try_from(max_owners) {
        Ok(limit) => distinct_count > limit,
        Err(_) => false,
    };
    let assignments_gap = snapshot.subscription_role_assignments.gap.is_some();
    let definitions_gap = snapshot.role_definitions.gap.is_some();
    if count_overflow {
        eval.undecided();
    } else if exceeds_max {
        eval.fail();
    } else if assignments_gap || definitions_gap {
        eval.undecided();
    }

    let zero_assignments_due_to_gap =
        assignments_gap && snapshot.subscription_role_assignments.items.is_empty();
    if !zero_assignments_due_to_gap {
        let detail = if assignments_gap || definitions_gap {
            format!(
                "At least {distinct_count} distinct principal(s) hold Owner in the partial listing at or above subscription {} (maximum {max_owners}; listing was incomplete). Eligible (PIM) assignments are not returned by Role Assignments - List.",
                snapshot.subscription.id
            )
        } else {
            format!(
                "{distinct_count} distinct principal(s) hold Owner at or above subscription {} (maximum {max_owners}). Eligible (PIM) assignments are not returned by Role Assignments - List.",
                snapshot.subscription.id
            )
        };
        eval.fact("owner-count".to_owned(), "Subscription Owner count", detail);
    }
    eval
}

fn rbac_no_guest_owners(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    // Evaluates all role assignments returned by List For Subscription without `$filter=atScope()`,
    // covering Owner assignments at, above, and inside the subscription (resource groups and
    // individual resources):
    // https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription
    eval.gap(
        &snapshot.all_subscription_role_assignments,
        "role assignments",
    );
    eval.gap(&snapshot.role_definitions, "role definitions");

    let owners = OwnerRoleMatcher::resolve(&snapshot.role_definitions.items);
    if owners.is_empty() {
        eval.undecided();
        eval.fact(
            "owner-role-unresolved".to_owned(),
            "Owner role definition not resolved",
            "The built-in Owner role definition could not be resolved from Azure RBAC role definitions, so Owner accounts could not be checked.".to_owned(),
        );
        return eval;
    }

    let owner_assignments: Vec<(usize, &Value)> = snapshot
        .all_subscription_role_assignments
        .items
        .iter()
        .enumerate()
        .filter(|(_, assignment)| {
            let role_def_id = properties(assignment)["roleDefinitionId"]
                .as_str()
                .unwrap_or_default();
            owners.matches(role_def_id)
        })
        .collect();

    let any_graph_read = owner_assignments.iter().any(|(_, assignment)| {
        let props = properties(assignment);
        let is_user = props["principalType"]
            .as_str()
            .map(str::trim)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("User"));
        is_user
            && props["principalId"]
                .as_str()
                .map(normalize)
                .filter(|id| !id.is_empty())
                .is_some_and(|id| snapshot.graph_users.get(&id).is_some_and(Result::is_ok))
    });

    let mut member_owner_assignments: usize = 0;
    let mut member_owner_users: BTreeSet<String> = BTreeSet::new();
    let mut non_user_owners: usize = 0;
    let mut tenant_graph_gaps: Vec<TenantGraphGap> = Vec::new();
    let mut recorded_per_user_gaps: HashSet<String> = HashSet::new();
    let mut failing_facts: Vec<(String, String, String)> = Vec::new();
    let mut undecided_facts: Vec<(String, String, String)> = Vec::new();

    for &(idx, assignment) in &owner_assignments {
        let props = properties(assignment);
        let principal_id = props["principalId"]
            .as_str()
            .map(normalize)
            .unwrap_or_default();
        let principal_type = props["principalType"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scope = props["scope"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let obs_key = format!(
            "owner-{idx}-{}",
            if principal_id.is_empty() {
                "unknown"
            } else {
                principal_id.as_str()
            }
        );

        let Some(principal_type) = principal_type else {
            eval.undecided();
            undecided_facts.push((
                obs_key,
                "Owner assignment".to_owned(),
                format!(
                    "Owner assignment at scope {scope} omitted principalType, so guest status cannot be verified."
                ),
            ));
            continue;
        };
        if principal_id.is_empty() {
            eval.undecided();
            undecided_facts.push((
                obs_key,
                "Owner assignment".to_owned(),
                format!(
                    "Owner assignment ({principal_type}) at scope {scope} omitted principalId, so guest status cannot be verified."
                ),
            ));
            continue;
        }
        if !principal_type.eq_ignore_ascii_case("User") {
            if principal_type.eq_ignore_ascii_case("Group")
                || principal_type.eq_ignore_ascii_case("ServicePrincipal")
                || principal_type.eq_ignore_ascii_case("Device")
            {
                if !checked_inc(&mut non_user_owners) {
                    eval.undecided();
                }
            } else {
                eval.undecided();
                undecided_facts.push((
                    obs_key,
                    "Unresolved Owner principal".to_owned(),
                    format!(
                        "Owner assignment for principal {principal_id} at scope {scope} has principalType '{principal_type}', which may be a deleted or external principal and cannot be verified as non-guest."
                    ),
                ));
            }
            continue;
        }

        match snapshot.graph_users.get(&principal_id) {
            Some(Ok(user)) => {
                let user_type = user
                    .user_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let upn_domain = user
                    .user_principal_name
                    .as_deref()
                    .and_then(|upn| upn.rsplit_once('@').map(|(_, domain)| domain.trim()))
                    .filter(|domain| !domain.is_empty())
                    .unwrap_or("unknown domain");
                let external_reasons = external_user_reasons(user);
                match user_type {
                    Some(ut) if ut.eq_ignore_ascii_case("Guest") => {
                        eval.fail();
                        let mut reasons = vec![format!("userType is {ut}")];
                        reasons.extend(external_reasons);
                        failing_facts.push((
                            obs_key,
                            "Guest Owner".to_owned(),
                            format!(
                                "Principal {principal_id} ({principal_type}, userType {ut}, domain {upn_domain}) holds Owner at scope {scope}; counted as external because {}.",
                                reasons.join("; ")
                            ),
                        ));
                    }
                    Some(ut) if ut.eq_ignore_ascii_case("Member") => {
                        if !external_reasons.is_empty() {
                            eval.fail();
                            failing_facts.push((
                                obs_key,
                                "External Owner".to_owned(),
                                format!(
                                    "Principal {principal_id} ({principal_type}, userType {ut}, domain {upn_domain}) holds Owner at scope {scope}; counted as external because {}.",
                                    external_reasons.join("; ")
                                ),
                            ));
                        } else {
                            if !checked_inc(&mut member_owner_assignments) {
                                eval.undecided();
                            }
                            member_owner_users.insert(principal_id);
                        }
                    }
                    Some(ut) if !external_reasons.is_empty() => {
                        eval.fail();
                        failing_facts.push((
                            obs_key,
                            "External Owner".to_owned(),
                            format!(
                                "Principal {principal_id} ({principal_type}, userType {ut}, domain {upn_domain}) holds Owner at scope {scope}; counted as external because {}.",
                                external_reasons.join("; ")
                            ),
                        ));
                    }
                    Some(ut) => {
                        eval.undecided();
                        undecided_facts.push((
                            obs_key,
                            "Owner account".to_owned(),
                            format!(
                                "Microsoft Graph reported unrecognised userType '{ut}' for Owner user {principal_id} (domain {upn_domain}) at scope {scope}."
                            ),
                        ));
                    }
                    None if !external_reasons.is_empty() => {
                        eval.fail();
                        failing_facts.push((
                            obs_key,
                            "External Owner".to_owned(),
                            format!(
                                "Principal {principal_id} ({principal_type}, userType not reported, domain {upn_domain}) holds Owner at scope {scope}; counted as external because {}.",
                                external_reasons.join("; ")
                            ),
                        ));
                    }
                    None => {
                        eval.undecided();
                        undecided_facts.push((
                            obs_key,
                            "Owner account".to_owned(),
                            format!(
                                "Microsoft Graph did not report userType for Owner user {principal_id} (domain {upn_domain}) at scope {scope}."
                            ),
                        ));
                    }
                }
            }
            Some(Err(err)) => {
                eval.undecided();
                if is_tenant_wide_graph_error(*err) {
                    record_tenant_gap(&mut tenant_graph_gaps, *err, &principal_id);
                } else if recorded_per_user_gaps.insert(principal_id.clone()) {
                    eval.note_gap(any_graph_read, err.reason());
                    undecided_facts.push((
                        format!("gap-graph-user-{principal_id}"),
                        "Not read".to_owned(),
                        describe_graph_user_error(&principal_id, *err),
                    ));
                }
            }
            None => {
                eval.undecided();
                if recorded_per_user_gaps.insert(principal_id.clone()) {
                    eval.note_gap(any_graph_read, SourceError::Unavailable.reason());
                    undecided_facts.push((
                        format!("gap-graph-user-{principal_id}"),
                        "Not read".to_owned(),
                        describe_graph_user_error(&principal_id, SourceError::Unavailable),
                    ));
                }
            }
        }
    }

    flush_tenant_gaps(&mut eval, tenant_graph_gaps, any_graph_read);
    if member_owner_assignments > 0 {
        eval.fact(
            "member-owners-summary".to_owned(),
            "Internal Owner accounts",
            format!(
                "Checked {member_owner_assignments} Owner assignment(s) across {} internal Member user account(s); none are guest or external accounts.",
                member_owner_users.len()
            ),
        );
    }
    if non_user_owners > 0 {
        eval.fact(
            "non-user-owners-summary".to_owned(),
            "Non-user Owner assignments",
            format!(
                "Observed {non_user_owners} non-user Owner assignment(s) (Group, ServicePrincipal, or Device); group membership is not expanded."
            ),
        );
    }
    eval.trimmable.extend(failing_facts);
    eval.trimmable.extend(undecided_facts);

    if owner_assignments.is_empty()
        && snapshot.all_subscription_role_assignments.gap.is_none()
        && snapshot.role_definitions.gap.is_none()
    {
        eval.fact(
            "no-owner-assignments".to_owned(),
            "Owner assignments",
            format!(
                "No Owner role assignments were found at, above, or inside subscription {}.",
                snapshot.subscription.id
            ),
        );
    } else if snapshot.all_subscription_role_assignments.gap.is_some()
        || snapshot.role_definitions.gap.is_some()
    {
        eval.undecided();
    }

    eval
}

fn rbac_no_disabled_accounts(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    // Evaluates all role assignments returned by List For Subscription without `$filter=atScope()`,
    // covering assignments at, above, and inside the subscription (resource groups and individual
    // resources):
    // https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription
    eval.gap(
        &snapshot.all_subscription_role_assignments,
        "role assignments",
    );

    let role_names = role_name_map(&snapshot.role_definitions.items);
    let any_graph_read =
        snapshot
            .all_subscription_role_assignments
            .items
            .iter()
            .any(|assignment| {
                let props = properties(assignment);
                let is_user = props["principalType"]
                    .as_str()
                    .map(str::trim)
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("User"));
                is_user
                    && props["principalId"]
                        .as_str()
                        .map(normalize)
                        .filter(|id| !id.is_empty())
                        .is_some_and(|id| snapshot.graph_users.get(&id).is_some_and(Result::is_ok))
            });

    let mut checked_user_assignments: usize = 0;
    let mut enabled_user_assignments: usize = 0;
    let mut enabled_users: BTreeSet<String> = BTreeSet::new();
    let mut tenant_graph_gaps: Vec<TenantGraphGap> = Vec::new();
    let mut recorded_per_user_gaps: HashSet<String> = HashSet::new();
    let mut failing_facts: Vec<(String, String, String)> = Vec::new();
    let mut undecided_facts: Vec<(String, String, String)> = Vec::new();

    for (idx, assignment) in snapshot
        .all_subscription_role_assignments
        .items
        .iter()
        .enumerate()
    {
        let props = properties(assignment);
        let principal_id = props["principalId"]
            .as_str()
            .map(normalize)
            .unwrap_or_default();
        let principal_type = props["principalType"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
        let role_label = resolve_role_label(role_def_id, &role_names);
        let scope = props["scope"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");

        let Some(principal_type) = principal_type else {
            eval.undecided();
            undecided_facts.push((
                format!("user-role-{idx}-unknown"),
                "Role assignment".to_owned(),
                format!(
                    "Role assignment for {role_label} at scope {scope} omitted principalType, so account sign-in status cannot be verified."
                ),
            ));
            continue;
        };
        if principal_id.is_empty() {
            eval.undecided();
            undecided_facts.push((
                format!("user-role-{idx}-unknown"),
                "Role assignment".to_owned(),
                format!(
                    "Role assignment ({principal_type}) for {role_label} at scope {scope} omitted principalId, so account sign-in status cannot be verified."
                ),
            ));
            continue;
        }
        if !principal_type.eq_ignore_ascii_case("User") {
            if !(principal_type.eq_ignore_ascii_case("Group")
                || principal_type.eq_ignore_ascii_case("ServicePrincipal")
                || principal_type.eq_ignore_ascii_case("ForeignGroup")
                || principal_type.eq_ignore_ascii_case("Device"))
            {
                eval.undecided();
                undecided_facts.push((
                    format!("user-role-{idx}-{principal_id}"),
                    "Unresolved role principal".to_owned(),
                    format!(
                        "Role assignment for principal {principal_id} ({role_label}) at scope {scope} has principalType '{principal_type}', which may be a deleted principal and cannot be verified as enabled."
                    ),
                ));
            }
            continue;
        }

        if !checked_inc(&mut checked_user_assignments) {
            eval.undecided();
        }
        let obs_key = format!("user-role-{idx}-{principal_id}");

        match snapshot.graph_users.get(&principal_id) {
            Some(Ok(user)) => {
                let upn = user
                    .user_principal_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown UPN");
                match user.account_enabled {
                    Some(false) => {
                        eval.fail();
                        failing_facts.push((
                            obs_key,
                            "Disabled user holds role".to_owned(),
                            format!(
                                "Disabled user {principal_id} ({upn}) holds {role_label} at scope {scope}."
                            ),
                        ));
                    }
                    Some(true) => {
                        if !checked_inc(&mut enabled_user_assignments) {
                            eval.undecided();
                        }
                        enabled_users.insert(principal_id);
                    }
                    None => {
                        eval.undecided();
                        undecided_facts.push((
                            obs_key,
                            "User role assignment".to_owned(),
                            format!(
                                "Microsoft Graph did not report accountEnabled for user {principal_id} ({upn}) holding {role_label} at scope {scope}."
                            ),
                        ));
                    }
                }
            }
            Some(Err(err)) => {
                eval.undecided();
                if is_tenant_wide_graph_error(*err) {
                    record_tenant_gap(&mut tenant_graph_gaps, *err, &principal_id);
                } else if recorded_per_user_gaps.insert(principal_id.clone()) {
                    eval.note_gap(any_graph_read, err.reason());
                    undecided_facts.push((
                        format!("gap-graph-user-{principal_id}"),
                        "Not read".to_owned(),
                        describe_graph_user_error(&principal_id, *err),
                    ));
                }
            }
            None => {
                eval.undecided();
                if recorded_per_user_gaps.insert(principal_id.clone()) {
                    eval.note_gap(any_graph_read, SourceError::Unavailable.reason());
                    undecided_facts.push((
                        format!("gap-graph-user-{principal_id}"),
                        "Not read".to_owned(),
                        describe_graph_user_error(&principal_id, SourceError::Unavailable),
                    ));
                }
            }
        }
    }

    flush_tenant_gaps(&mut eval, tenant_graph_gaps, any_graph_read);
    if enabled_user_assignments > 0 {
        eval.fact(
            "enabled-user-roles-summary".to_owned(),
            "Enabled user roles",
            format!(
                "Checked {enabled_user_assignments} role assignment(s) across {} enabled user account(s); all report accountEnabled true.",
                enabled_users.len()
            ),
        );
    }
    eval.trimmable.extend(failing_facts);
    eval.trimmable.extend(undecided_facts);

    if checked_user_assignments == 0
        && snapshot.all_subscription_role_assignments.gap.is_none()
        && eval.outcome == Outcome::Passed
    {
        eval.fact(
            "no-user-role-assignments".to_owned(),
            "User role assignments",
            format!(
                "No User role assignments were found at, above, or inside subscription {}.",
                snapshot.subscription.id
            ),
        );
    } else if snapshot.all_subscription_role_assignments.gap.is_some() {
        eval.undecided();
    }

    eval
}

/// Whether NSG destination port ranges (`*`, `n`, or `a-b`) cover every port in `1..=65535`
/// (including `0..=65535` and merged split ranges such as `["0-1023", "1024-65535"]`).
pub(crate) fn covers_all_ports(ranges: &[&str]) -> bool {
    let mut intervals: Vec<(u32, u32)> = Vec::new();
    for raw in ranges {
        let range = raw.trim();
        if range == "*" {
            return true;
        }
        let parsed = match range.split_once('-') {
            Some((low, high)) => match (low.trim().parse::<u16>(), high.trim().parse::<u16>()) {
                (Ok(low), Ok(high)) if low <= high => Some((u32::from(low), u32::from(high))),
                _ => None,
            },
            None => range
                .parse::<u16>()
                .ok()
                .map(|port| (u32::from(port), u32::from(port))),
        };
        if let Some(interval) = parsed {
            intervals.push(interval);
        }
    }
    if intervals.is_empty() {
        return false;
    }
    intervals.sort_unstable();
    let max_port = u32::from(u16::MAX);
    let mut covered_until: u32 = 0;
    for (low, high) in intervals {
        if high == 0 {
            continue;
        }
        let effective_low = low.max(1);
        let Some(next_required) = covered_until.checked_add(1) else {
            return true;
        };
        if effective_low > next_required {
            return false;
        }
        covered_until = covered_until.max(high);
        if covered_until >= max_port {
            return true;
        }
    }
    covered_until >= max_port
}

fn association_ids(group: &Value, field: &str) -> Vec<String> {
    properties(group)[field]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item["id"]
                .as_str()
                .or_else(|| item["name"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .collect()
}

fn nsg_no_all_ports_from_internet(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.network_security_groups;
    eval.gap(listing, "network security groups");
    if parameters.internet_sources.is_empty() {
        eval.missing_parameter("internetSourcePrefixes", "Internet source prefixes");
        return eval;
    }

    let mut failing_rules: usize = 0;
    for (g_idx, group) in listing.items.iter().enumerate() {
        let group_name = resource_name(group);
        let group_id = group["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&group_name);
        let subnets = association_ids(group, "subnets");
        let nics = association_ids(group, "networkInterfaces");
        let associations = match (subnets.is_empty(), nics.is_empty()) {
            (true, true) => "attached to no subnets or network interfaces".to_owned(),
            (false, true) => format!("attached to subnets [{}]", subnets.join(", ")),
            (true, false) => format!("attached to network interfaces [{}]", nics.join(", ")),
            (false, false) => format!(
                "attached to subnets [{}] and network interfaces [{}]",
                subnets.join(", "),
                nics.join(", ")
            ),
        };
        let rules = properties(group)["securityRules"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(
                properties(group)["defaultSecurityRules"]
                    .as_array()
                    .into_iter()
                    .flatten(),
            );
        for (r_idx, rule_item) in rules.enumerate() {
            let props = properties(rule_item);
            let inbound_allow = props["direction"]
                .as_str()
                .is_some_and(|dir| dir.trim().eq_ignore_ascii_case("Inbound"))
                && props["access"]
                    .as_str()
                    .is_some_and(|acc| acc.trim().eq_ignore_ascii_case("Allow"));
            let protocol = props["protocol"]
                .as_str()
                .map(str::trim)
                .unwrap_or_default();
            let port_protocol = protocol == "*"
                || protocol.eq_ignore_ascii_case("Tcp")
                || protocol.eq_ignore_ascii_case("Udp");
            let sources = strings(
                &props["sourceAddressPrefix"],
                &props["sourceAddressPrefixes"],
            );
            let from_internet = sources.iter().any(|source| {
                parameters
                    .internet_sources
                    .iter()
                    .any(|internet| internet.eq_ignore_ascii_case(source.trim()))
            });
            let ranges = strings(
                &props["destinationPortRange"],
                &props["destinationPortRanges"],
            );
            let all_ports = covers_all_ports(&ranges);
            if inbound_allow && port_protocol && from_internet && all_ports {
                eval.fail();
                if !checked_inc(&mut failing_rules) {
                    eval.undecided();
                }
                let rule_name = resource_name(rule_item);
                let priority = props["priority"]
                    .as_i64()
                    .map_or_else(|| "not reported".to_owned(), |p| p.to_string());
                eval.fact(
                    format!("nsg-{g_idx}-{r_idx}-{rule_name}"),
                    "All ports open to the Internet",
                    format!(
                        "{group_name} ({group_id}), rule {rule_name} (priority {priority}, protocol {protocol}): allows all destination ports [{}] from [{}]; {associations}.",
                        ranges.join(", "),
                        sources.join(", ")
                    ),
                );
            }
        }
    }

    eval.not_applicable_when_empty(listing, "network security groups");
    if !listing.items.is_empty() && failing_rules == 0 && listing.gap.is_none() {
        eval.fact(
            "nsg-summary".to_owned(),
            "Network security groups",
            format!(
                "Checked {} network security group(s); no inbound Allow rule opens all ports from the Internet.",
                listing.items.len()
            ),
        );
    }
    eval
}

fn sql_auditing_enabled(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    let servers = &snapshot.sql.servers;
    eval.gap(servers, "SQL servers");

    let any_auditing_read = snapshot.sql.auditing_settings.iter().any(Result::is_ok);
    for (idx, server) in servers.items.iter().enumerate() {
        let name = resource_name(server);
        let server_id = server["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&name);
        let obs_key = format!("sql-audit-{idx}-{name}");
        match snapshot.sql.auditing_settings.get(idx) {
            Some(Ok(policy)) => {
                let props = properties(policy);
                let state = props["state"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let endpoint = props["storageEndpoint"]
                    .as_str()
                    .map(str::trim)
                    .and_then(|s| s.split(['?', '#']).next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let azure_monitor = props["isAzureMonitorTargetEnabled"].as_bool();
                match state {
                    Some(s) if s.eq_ignore_ascii_case("Enabled") => {
                        let monitor_text = match azure_monitor {
                            Some(true) => "true",
                            Some(false) => "false",
                            None => "not reported",
                        };
                        eval.fact(
                            obs_key,
                            "SQL server auditing",
                            format!(
                                "{name} ({server_id}): auditing state Enabled (storageEndpoint {}, isAzureMonitorTargetEnabled {monitor_text}).",
                                endpoint.unwrap_or("none")
                            ),
                        );
                    }
                    Some(s) if s.eq_ignore_ascii_case("Disabled") => {
                        eval.fail();
                        eval.fact(
                            obs_key,
                            "SQL server auditing",
                            format!("{name} ({server_id}): auditing state Disabled."),
                        );
                    }
                    Some(other) => {
                        eval.undecided();
                        eval.fact(
                            obs_key,
                            "SQL server auditing",
                            format!(
                                "{name} ({server_id}): auditing state '{other}' is unrecognised."
                            ),
                        );
                    }
                    None => {
                        eval.undecided();
                        eval.fact(
                            obs_key,
                            "SQL server auditing",
                            format!("{name} ({server_id}): auditing state was not reported."),
                        );
                    }
                }
            }
            Some(Err(err)) => {
                eval.partial_gap(
                    *err,
                    any_auditing_read,
                    format!("gap-auditing-settings-{idx}-{name}"),
                    format!(
                        "The auditing settings of {name} ({server_id}) could not be read: {}.",
                        err.describe()
                    ),
                );
                eval.undecided();
            }
            None => {
                eval.partial_gap(
                    SourceError::Unavailable,
                    any_auditing_read,
                    format!("gap-auditing-settings-{idx}-{name}"),
                    format!(
                        "The auditing settings of {name} ({server_id}) could not be read: {}.",
                        SourceError::Unavailable.describe()
                    ),
                );
                eval.undecided();
            }
        }
    }

    eval.not_applicable_when_empty(servers, "SQL servers");
    eval
}

pub(crate) fn is_master_database(db: &Value) -> bool {
    db["name"].as_str().is_some_and(|name| {
        let trimmed = name.trim();
        trimmed.eq_ignore_ascii_case("master")
            || trimmed
                .rsplit('/')
                .next()
                .is_some_and(|tail| tail.eq_ignore_ascii_case("master"))
    })
}

fn sql_tde_enabled(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    let servers = &snapshot.sql.servers;
    eval.gap(servers, "SQL servers");

    let mut user_dbs: usize = 0;
    let mut any_gap = servers.gap.is_some();
    let any_tde_read = snapshot
        .sql
        .database_tde
        .iter()
        .flatten()
        .flatten()
        .any(Result::is_ok);
    let any_dbs_observed = snapshot
        .sql
        .databases
        .iter()
        .any(|dbs| dbs.gap.is_none() || !dbs.items.is_empty());
    let any_db_or_tde_observed = any_tde_read || any_dbs_observed;

    for (s_idx, server) in servers.items.iter().enumerate() {
        let server_name = resource_name(server);
        let server_id = server["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&server_name);
        let (Some(dbs), Some(tde_list)) = (
            snapshot.sql.databases.get(s_idx),
            snapshot.sql.database_tde.get(s_idx),
        ) else {
            any_gap = true;
            eval.partial_gap(
                SourceError::Unavailable,
                any_db_or_tde_observed,
                format!("gap-sql-databases-{s_idx}-{server_name}"),
                format!(
                    "The SQL databases of {server_name} ({server_id}) could not be read: {}.",
                    SourceError::Unavailable.describe()
                ),
            );
            eval.undecided();
            continue;
        };

        if let Some(err) = dbs.gap {
            any_gap = true;
            eval.partial_gap(
                err,
                any_db_or_tde_observed,
                format!("gap-sql-databases-{s_idx}-{server_name}"),
                format!(
                    "The SQL databases of {server_name} ({server_id}) could not be read in full: {}.",
                    err.describe()
                ),
            );
            eval.undecided();
        }

        for (d_idx, db) in dbs.items.iter().enumerate() {
            if is_master_database(db) {
                continue;
            }
            if !checked_inc(&mut user_dbs) {
                eval.undecided();
            }
            let db_name = resource_name(db);
            let db_id = db["id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&db_name);
            let obs_key = format!("tde-{s_idx}-{d_idx}-{db_name}");

            match tde_list.get(d_idx) {
                Some(Some(Ok(tde))) => {
                    let state = properties(tde)["state"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    match state {
                        Some(s) if s.eq_ignore_ascii_case("Enabled") => {
                            eval.fact(
                                obs_key,
                                "SQL database encryption",
                                format!(
                                    "{server_name}/{db_name} ({db_id}): transparent data encryption state Enabled."
                                ),
                            );
                        }
                        Some(s) if s.eq_ignore_ascii_case("Disabled") => {
                            eval.fail();
                            eval.fact(
                                obs_key,
                                "SQL database encryption",
                                format!(
                                    "{server_name}/{db_name} ({db_id}): transparent data encryption state Disabled."
                                ),
                            );
                        }
                        Some(other) => {
                            eval.undecided();
                            eval.fact(
                                obs_key,
                                "SQL database encryption",
                                format!(
                                    "{server_name}/{db_name} ({db_id}): transparent data encryption state '{other}' is unrecognised."
                                ),
                            );
                        }
                        None => {
                            eval.undecided();
                            eval.fact(
                                obs_key,
                                "SQL database encryption",
                                format!(
                                    "{server_name}/{db_name} ({db_id}): transparent data encryption state was not reported."
                                ),
                            );
                        }
                    }
                }
                Some(Some(Err(err))) => {
                    eval.partial_gap(
                        *err,
                        any_tde_read,
                        format!("gap-tde-{s_idx}-{d_idx}-{server_name}-{db_name}"),
                        format!(
                            "The TDE setting of {server_name}/{db_name} ({db_id}) could not be read: {}.",
                            err.describe()
                        ),
                    );
                    eval.undecided();
                }
                _ => {
                    eval.partial_gap(
                        SourceError::Unavailable,
                        any_tde_read,
                        format!("gap-tde-{s_idx}-{d_idx}-{server_name}-{db_name}"),
                        format!(
                            "The TDE setting of {server_name}/{db_name} ({db_id}) could not be read: {}.",
                            SourceError::Unavailable.describe()
                        ),
                    );
                    eval.undecided();
                }
            }
        }
    }

    if user_dbs == 0 && !any_gap {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-sql-databases".to_owned(),
            "Nothing to check",
            "The subscription has no user Azure SQL databases.".to_owned(),
        );
    }
    eval
}

pub(super) fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
) -> Option<Evaluation> {
    match rule.id {
        id if id == RBAC_OWNER_COUNT_MAX.id => Some(rbac_owner_count_max(snapshot, parameters)),
        id if id == RBAC_NO_GUEST_OWNERS.id => Some(rbac_no_guest_owners(snapshot)),
        id if id == RBAC_NO_DISABLED_ACCOUNTS.id => Some(rbac_no_disabled_accounts(snapshot)),
        id if id == NSG_NO_ALL_PORTS.id => {
            Some(nsg_no_all_ports_from_internet(snapshot, parameters))
        }
        id if id == SQL_AUDITING_ENABLED.id => Some(sql_auditing_enabled(snapshot)),
        id if id == SQL_TDE_ENABLED.id => Some(sql_tde_enabled(snapshot)),
        _ => None,
    }
}

#[cfg(test)]
mod b219c_tests {
    use chrono::{DateTime, TimeZone, Utc};
    use serde_json::json;

    use super::*;
    use crate::{
        azure::{
            collect::{GraphUserIdentity, Refusal, Subscription},
            source::Listing,
        },
        connector_contract::{CheckResult, CoverageReason, CoverageState, portable},
    };

    const WORKSPACE: &str = "northwind";
    const SUB_ID: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
    const OWNER_GUID: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    const CONTRIBUTOR_GUID: &str = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    const READER_GUID: &str = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
    const USER_1: &str = "11111111-1111-4111-8111-111111111111";
    const USER_2: &str = "22222222-2222-4222-8222-222222222222";
    const USER_3: &str = "33333333-3333-4333-8333-333333333333";

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap()
    }

    fn guid(index: usize) -> String {
        format!("10000000-0000-4000-8000-{index:012x}")
    }

    fn role_def_id(guid: &str) -> String {
        format!("/subscriptions/{SUB_ID}/providers/Microsoft.Authorization/roleDefinitions/{guid}")
    }

    fn standard_role_definitions() -> Listing {
        Listing {
            items: vec![
                json!({
                    "id": role_def_id(OWNER_GUID),
                    "name": OWNER_GUID,
                    "properties": { "roleName": "Owner", "type": "BuiltInRole" }
                }),
                json!({
                    "id": role_def_id(CONTRIBUTOR_GUID),
                    "name": CONTRIBUTOR_GUID,
                    "properties": { "roleName": "Contributor", "type": "BuiltInRole" }
                }),
                json!({
                    "id": role_def_id(READER_GUID),
                    "name": READER_GUID,
                    "properties": { "roleName": "Reader", "type": "BuiltInRole" }
                }),
            ],
            gap: None,
        }
    }

    fn base_snapshot() -> Snapshot {
        let mut snap = Snapshot::refused(
            Subscription {
                id: SUB_ID.to_owned(),
                name: "Northwind Production".to_owned(),
            },
            Refusal::OtherTenant,
        );
        snap.refusal = None;
        snap.role_definitions = standard_role_definitions();
        snap
    }

    fn role_assignment(
        name: &str,
        principal_id: &str,
        principal_type: &str,
        role_guid: &str,
        scope: &str,
    ) -> Value {
        json!({
            "id": format!("{scope}/providers/Microsoft.Authorization/roleAssignments/{name}"),
            "name": name,
            "properties": {
                "principalId": principal_id,
                "principalType": principal_type,
                "roleDefinitionId": role_def_id(role_guid),
                "scope": scope,
                "createdOn": "2026-10-15T08:30:00Z"
            }
        })
    }

    fn member_user(id: &str, upn: &str, account_enabled: bool) -> GraphUser {
        GraphUser {
            id: Some(id.to_owned()),
            user_principal_name: Some(upn.to_owned()),
            user_type: Some("Member".to_owned()),
            account_enabled: Some(account_enabled),
            external_user_state: None,
            creation_type: None,
            identities: Vec::new(),
        }
    }

    fn eval_rule(snapshot: &Snapshot, params: &Parameters, rule: RuleIdentity) -> CheckResult {
        let now = fixed_now();
        let e8_settings = super::super::EssentialEightSettings::defaults();
        super::super::results(WORKSPACE, snapshot, params, &e8_settings, now, now)
            .into_iter()
            .find(|result| result.collection().rule.id == rule.id)
            .unwrap_or_else(|| panic!("missing result for {}", rule.id))
    }

    fn assert_portable_fits_and_replays(result: &CheckResult) {
        assert!(
            portable::fits(WORKSPACE, result),
            "check {} exceeded portable::MAX_BYTES",
            result.collection().rule.id
        );
        let bundle = portable::export(WORKSPACE, result).expect("portable export");
        let verified = bundle
            .replay(super::super::RULES)
            .expect("portable offline replay");
        assert_eq!(verified.outcome, result.outcome());
        assert_eq!(verified.check_id, bundle.check_id);
    }

    #[test]
    fn disabled_account_fails_on_resource_group_and_single_resource_scopes() {
        let params = Parameters::default();
        let sub_scope = format!("/subscriptions/{SUB_ID}");
        let rg_scope = format!("/subscriptions/{SUB_ID}/resourceGroups/nw-prod");
        let res_scope = format!(
            "/subscriptions/{SUB_ID}/resourceGroups/nw-prod/providers/Microsoft.KeyVault/vaults/nw-kv"
        );

        // Disabled user holding Contributor on a resource group fails while atScope() only has enabled Owner.
        let mut rg_snap = base_snapshot();
        let sub_owner = role_assignment("sub-own", USER_1, "User", OWNER_GUID, &sub_scope);
        let rg_disabled =
            role_assignment("rg-contrib", USER_2, "User", CONTRIBUTOR_GUID, &rg_scope);
        rg_snap.subscription_role_assignments.items = vec![sub_owner.clone()];
        rg_snap.all_subscription_role_assignments.items = vec![sub_owner.clone(), rg_disabled];
        rg_snap.graph_users.insert(
            USER_1.to_owned(),
            Ok(member_user(USER_1, "alice@northwind.example", true)),
        );
        rg_snap.graph_users.insert(
            USER_2.to_owned(),
            Ok(member_user(USER_2, "departed-rg@northwind.example", false)),
        );

        let rg_check = eval_rule(&rg_snap, &params, RBAC_NO_DISABLED_ACCOUNTS);
        assert_eq!(rg_check.outcome(), Outcome::Failed);
        assert_eq!(
            rg_check.collection().coverage.state(),
            CoverageState::Complete
        );
        assert!(rg_check.observations().iter().any(|obs| {
            obs.detail.contains(USER_2)
                && obs.detail.contains("Contributor")
                && obs.detail.contains(&rg_scope)
        }));
        assert_portable_fits_and_replays(&rg_check);

        // `azure-rbac-owner-count-max` keeps `atScope()` only.
        let count_check = eval_rule(&rg_snap, &params, RBAC_OWNER_COUNT_MAX);
        assert_eq!(count_check.outcome(), Outcome::Passed);

        // Disabled user holding Reader on a single resource fails with resource scope in evidence.
        let mut res_snap = base_snapshot();
        let res_disabled = role_assignment("res-rdr", USER_3, "User", READER_GUID, &res_scope);
        res_snap.subscription_role_assignments.items = vec![sub_owner.clone()];
        res_snap.all_subscription_role_assignments.items = vec![sub_owner, res_disabled];
        res_snap.graph_users.insert(
            USER_1.to_owned(),
            Ok(member_user(USER_1, "alice@northwind.example", true)),
        );
        res_snap.graph_users.insert(
            USER_3.to_owned(),
            Ok(member_user(USER_3, "departed-res@northwind.example", false)),
        );

        let res_check = eval_rule(&res_snap, &params, RBAC_NO_DISABLED_ACCOUNTS);
        assert_eq!(res_check.outcome(), Outcome::Failed);
        assert_eq!(
            res_check.collection().coverage.state(),
            CoverageState::Complete
        );
        assert!(res_check.observations().iter().any(|obs| {
            obs.detail.contains(USER_3)
                && obs.detail.contains("Reader")
                && obs.detail.contains(&res_scope)
        }));
        assert_portable_fits_and_replays(&res_check);

        let checks = CATALOG_RBAC_NO_DISABLED_ACCOUNTS.versions[0].checks;
        assert!(checks.contains("resource groups") && checks.contains("individual resources"));
    }

    #[test]
    fn guest_owners_fails_external_b2b_members_and_passes_internal_members() {
        let params = Parameters::default();
        let sub_scope = format!("/subscriptions/{SUB_ID}");

        // Internal members (including corporate AD FS federation and EmailVerified) pass.
        let mut internal_snap = base_snapshot();
        internal_snap.all_subscription_role_assignments.items = vec![
            role_assignment("own-1", USER_1, "User", OWNER_GUID, &sub_scope),
            role_assignment("own-2", USER_2, "User", OWNER_GUID, &sub_scope),
        ];
        let mut adfs_member = member_user(USER_1, "alice@northwind.example", true);
        adfs_member.identities = vec![
            GraphUserIdentity {
                sign_in_type: Some("userPrincipalName".to_owned()),
                issuer: Some("northwind.onmicrosoft.com".to_owned()),
            },
            GraphUserIdentity {
                sign_in_type: Some("federated".to_owned()),
                issuer: Some("http://fs.northwind.example/adfs/services/trust".to_owned()),
            },
        ];
        let mut email_verified_member = member_user(USER_2, "bob@northwind.example", true);
        email_verified_member.creation_type = Some("EmailVerified".to_owned());
        internal_snap
            .graph_users
            .insert(USER_1.to_owned(), Ok(adfs_member));
        internal_snap
            .graph_users
            .insert(USER_2.to_owned(), Ok(email_verified_member));

        let pass_check = eval_rule(&internal_snap, &params, RBAC_NO_GUEST_OWNERS);
        assert_eq!(pass_check.outcome(), Outcome::Passed);
        assert_eq!(
            pass_check.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_portable_fits_and_replays(&pass_check);

        // External B2B accounts with userType Member fail, explaining why each counts as external.
        let ext_upn = member_user(
            USER_2,
            "partner_contoso.com#EXT#@northwind.onmicrosoft.com",
            true,
        );

        let mut ext_state = member_user(USER_2, "partner@northwind.example", true);
        ext_state.external_user_state = Some("Accepted".to_owned());

        let mut ext_invitation = member_user(USER_2, "partner@northwind.example", true);
        ext_invitation.creation_type = Some("Invitation".to_owned());

        let mut ext_sssu = member_user(USER_2, "partner@northwind.example", true);
        ext_sssu.creation_type = Some("SelfServiceSignUp".to_owned());

        let mut ext_issuer = member_user(USER_2, "partner@northwind.example", true);
        ext_issuer.identities = vec![GraphUserIdentity {
            sign_in_type: Some("federated".to_owned()),
            issuer: Some("ExternalAzureAD".to_owned()),
        }];

        for (label, user, expected_reason_token) in [
            ("#EXT# UPN Member", ext_upn, "#EXT#"),
            ("externalUserState Member", ext_state, "externalUserState"),
            ("Invitation Member", ext_invitation, "Invitation"),
            ("SelfServiceSignUp Member", ext_sssu, "SelfServiceSignUp"),
            (
                "ExternalAzureAD issuer Member",
                ext_issuer,
                "ExternalAzureAD",
            ),
        ] {
            let mut snap = base_snapshot();
            let assign = role_assignment("ext-own", USER_2, "User", OWNER_GUID, &sub_scope);
            snap.all_subscription_role_assignments.items = vec![assign];
            snap.graph_users.insert(USER_2.to_owned(), Ok(user));

            let check = eval_rule(&snap, &params, RBAC_NO_GUEST_OWNERS);
            assert_eq!(check.outcome(), Outcome::Failed, "{label}");
            assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
            assert!(
                check.observations().iter().any(|obs| {
                    obs.detail.contains(USER_2)
                        && obs.detail.contains("Member")
                        && obs.detail.contains(expected_reason_token)
                        && obs.detail.contains(&sub_scope)
                }),
                "{label}: expected observation explaining {expected_reason_token}; got {:?}",
                check.observations()
            );
            assert_portable_fits_and_replays(&check);
        }
    }

    #[test]
    fn graph_rules_fit_portable_export_across_passing_tenant_error_failing_and_undecided_rows() {
        let params = Parameters::default();
        let count = 400usize;
        let sub_scope = format!("/subscriptions/{SUB_ID}");

        // (a) Passing rows: 400 enabled internal Member Owners + 400 non-user Owners fit cleanly via summaries.
        let mut passing_snap = base_snapshot();
        for i in 0..count {
            let uid = guid(i);
            let sp_id = guid(10_000 + i);
            let scope = format!(
                "/subscriptions/{SUB_ID}/resourceGroups/rg-{i}/providers/Microsoft.Storage/storageAccounts/st{i}"
            );
            passing_snap
                .all_subscription_role_assignments
                .items
                .push(role_assignment(
                    &format!("own-u-{i}"),
                    &uid,
                    "User",
                    OWNER_GUID,
                    &scope,
                ));
            passing_snap
                .all_subscription_role_assignments
                .items
                .push(role_assignment(
                    &format!("own-sp-{i}"),
                    &sp_id,
                    "ServicePrincipal",
                    OWNER_GUID,
                    &scope,
                ));
            passing_snap.graph_users.insert(
                uid.clone(),
                Ok(member_user(&uid, &format!("u{i}@northwind.example"), true)),
            );
        }
        let pass_guest = eval_rule(&passing_snap, &params, RBAC_NO_GUEST_OWNERS);
        assert_eq!(pass_guest.outcome(), Outcome::Passed);
        assert_eq!(pass_guest.observations().len(), 2);
        assert_portable_fits_and_replays(&pass_guest);

        let pass_disabled = eval_rule(&passing_snap, &params, RBAC_NO_DISABLED_ACCOUNTS);
        assert_eq!(pass_disabled.outcome(), Outcome::Passed);
        assert_eq!(pass_disabled.observations().len(), 1);
        assert_portable_fits_and_replays(&pass_disabled);

        // (b) Tenant/token-wide Graph failures (403, 401, 429) across 400 users are recorded ONCE.
        for (err, expected_reason) in [
            (
                SourceError::PermissionDenied,
                CoverageReason::MissingPermission,
            ),
            (
                SourceError::CredentialExpired,
                CoverageReason::SourceUnavailable,
            ),
            (SourceError::RateLimited, CoverageReason::RateLimit),
        ] {
            let mut err_snap = base_snapshot();
            for i in 0..count {
                let uid = guid(i);
                err_snap
                    .all_subscription_role_assignments
                    .items
                    .push(role_assignment(
                        &format!("own-{i}"),
                        &uid,
                        "User",
                        OWNER_GUID,
                        &sub_scope,
                    ));
                err_snap.graph_users.insert(uid, Err(err));
            }
            for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
                let check = eval_rule(&err_snap, &params, rule);
                assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
                assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
                assert_eq!(check.collection().coverage.reasons(), [expected_reason]);
                assert_eq!(
                    check.observations().len(),
                    1,
                    "{} must collapse tenant-wide {err:?} into 1 observation",
                    rule.id
                );
                assert!(check.observations()[0].detail.contains(&count.to_string()));
                assert_portable_fits_and_replays(&check);
            }
        }

        // (c) Failing rows over 64 KiB: keep largest fitting prefix and record omitted count.
        let mut failing_snap = base_snapshot();
        for i in 0..count {
            let uid = guid(i);
            let scope = format!(
                "/subscriptions/{SUB_ID}/resourceGroups/rg-prod-{i:04}/providers/Microsoft.Storage/storageAccounts/storageacct{i:04}"
            );
            failing_snap
                .all_subscription_role_assignments
                .items
                .push(role_assignment(
                    &format!("fail-{i}"),
                    &uid,
                    "User",
                    OWNER_GUID,
                    &scope,
                ));
            let mut user = member_user(
                &uid,
                &format!("partner_{i}_contoso.com#EXT#@northwind.onmicrosoft.com"),
                false,
            );
            user.external_user_state = Some("Accepted".to_owned());
            failing_snap.graph_users.insert(uid, Ok(user));
        }
        for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
            let check = eval_rule(&failing_snap, &params, rule);
            assert_eq!(check.outcome(), Outcome::Failed, "{}", rule.id);
            assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
            assert!(check.observations().len() > 1);
            assert!(check.observations().len() < count);
            assert!(
                check
                    .observations()
                    .iter()
                    .any(|obs| obs.key == "observations-not-listed"),
                "{} must add an omitted-count observation",
                rule.id
            );
            assert_portable_fits_and_replays(&check);
        }

        // (d) Undecided / per-object 404 rows over 64 KiB, plus mixed failing + 404 prioritizing failures.
        let mut not_found_snap = base_snapshot();
        for i in 0..count {
            let uid = guid(i);
            not_found_snap
                .all_subscription_role_assignments
                .items
                .push(role_assignment(
                    &format!("nf-{i}"),
                    &uid,
                    "User",
                    OWNER_GUID,
                    &sub_scope,
                ));
            not_found_snap
                .graph_users
                .insert(uid, Err(SourceError::NotFound));
        }
        for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
            let check = eval_rule(&not_found_snap, &params, rule);
            assert_eq!(
                check.outcome(),
                Outcome::InsufficientEvidence,
                "{}",
                rule.id
            );
            assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
            let reasons = check.collection().coverage.reasons();
            assert_eq!(reasons, [CoverageReason::SourceUnavailable]);
            assert!(check.observations().len() > 1);
            assert!(check.observations().len() < count);
            let has_notice = check
                .observations()
                .iter()
                .any(|obs| obs.key == "observations-not-listed");
            assert!(has_notice);
            assert_portable_fits_and_replays(&check);
        }

        // Mixed: 2 failing users appended AFTER 400 deleted (404) users in the listing must still be kept first.
        let mut mixed_snap = not_found_snap;
        for (idx, uid) in [(1, USER_1), (2, USER_2)] {
            mixed_snap
                .all_subscription_role_assignments
                .items
                .push(role_assignment(
                    &format!("late-fail-{idx}"),
                    uid,
                    "User",
                    OWNER_GUID,
                    &sub_scope,
                ));
            let user = GraphUser {
                id: Some(uid.to_owned()),
                user_principal_name: Some("ext#EXT#@partner.onmicrosoft.com".to_owned()),
                user_type: Some("Guest".to_owned()),
                account_enabled: Some(false),
                external_user_state: Some("Accepted".to_owned()),
                creation_type: Some("Invitation".to_owned()),
                identities: Vec::new(),
            };
            mixed_snap.graph_users.insert(uid.to_owned(), Ok(user));
        }
        for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
            let check = eval_rule(&mixed_snap, &params, rule);
            assert_eq!(check.outcome(), Outcome::Failed, "{}", rule.id);
            assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
            assert!(
                check
                    .observations()
                    .iter()
                    .any(|obs| obs.detail.contains(USER_1))
                    && check
                        .observations()
                        .iter()
                        .any(|obs| obs.detail.contains(USER_2)),
                "{} must retain failing observations ahead of trimmed 404 rows",
                rule.id
            );
            assert_portable_fits_and_replays(&check);
        }
    }

    #[test]
    fn graph_short_circuit_preserves_failed_and_insufficient_evidence() {
        let params = Parameters::default();
        let sub_scope = format!("/subscriptions/{SUB_ID}");

        // Already-violated user + short-circuited remaining users -> stays Failed with Partial coverage.
        for (err, expected_reason) in [
            (SourceError::RateLimited, CoverageReason::RateLimit),
            (
                SourceError::PermissionDenied,
                CoverageReason::MissingPermission,
            ),
            (
                SourceError::CredentialExpired,
                CoverageReason::SourceUnavailable,
            ),
        ] {
            let mut snap = base_snapshot();
            let bad = role_assignment("own-bad", USER_1, "User", OWNER_GUID, &sub_scope);
            snap.all_subscription_role_assignments.items.push(bad);
            snap.graph_users.insert(
                USER_1.to_owned(),
                Ok(GraphUser {
                    id: Some(USER_1.to_owned()),
                    user_principal_name: Some("guest#EXT#@partner.onmicrosoft.com".to_owned()),
                    user_type: Some("Guest".to_owned()),
                    account_enabled: Some(false),
                    external_user_state: Some("Accepted".to_owned()),
                    creation_type: Some("Invitation".to_owned()),
                    identities: Vec::new(),
                }),
            );
            for i in 0..25 {
                let uid = guid(i);
                snap.all_subscription_role_assignments
                    .items
                    .push(role_assignment(
                        &format!("own-skip-{i}"),
                        &uid,
                        "User",
                        OWNER_GUID,
                        &sub_scope,
                    ));
                snap.graph_users.insert(uid, Err(err));
            }
            for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
                let check = eval_rule(&snap, &params, rule);
                assert_eq!(check.outcome(), Outcome::Failed, "{} {err:?}", rule.id);
                assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
                assert_eq!(check.collection().coverage.reasons(), [expected_reason]);
                assert_eq!(check.observations().len(), 2);
                assert_portable_fits_and_replays(&check);
            }
        }

        // Compliant first user + short-circuited remaining users -> InsufficientEvidence + Partial.
        let mut snap = base_snapshot();
        let ok = role_assignment("own-ok", USER_1, "User", OWNER_GUID, &sub_scope);
        snap.all_subscription_role_assignments.items.push(ok);
        snap.graph_users.insert(
            USER_1.to_owned(),
            Ok(member_user(USER_1, "alice@northwind.example", true)),
        );
        for i in 0..25 {
            let uid = guid(i);
            snap.all_subscription_role_assignments
                .items
                .push(role_assignment(
                    &format!("own-skip-{i}"),
                    &uid,
                    "User",
                    OWNER_GUID,
                    &sub_scope,
                ));
            snap.graph_users
                .insert(uid, Err(SourceError::PermissionDenied));
        }
        for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
            let check = eval_rule(&snap, &params, rule);
            assert_eq!(
                check.outcome(),
                Outcome::InsufficientEvidence,
                "{}",
                rule.id
            );
            assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
            let reasons = check.collection().coverage.reasons();
            assert_eq!(reasons, [CoverageReason::MissingPermission]);
            assert_portable_fits_and_replays(&check);
        }
    }

    #[test]
    fn sql_tde_multi_server_gap_records_partial_coverage() {
        let params = Parameters::default();
        let srv_a_id = format!(
            "/subscriptions/{SUB_ID}/resourceGroups/nw-rg/providers/Microsoft.Sql/servers/nw-sql-a"
        );
        let srv_b_id = format!(
            "/subscriptions/{SUB_ID}/resourceGroups/nw-rg/providers/Microsoft.Sql/servers/nw-sql-b"
        );
        let appdb_id = format!("{srv_a_id}/databases/appdb");
        let tde_disabled = json!({ "name": "current", "properties": { "state": "Disabled" } });
        let tde_enabled = json!({ "name": "current", "properties": { "state": "Enabled" } });

        // (a) srv-a appdb TDE Disabled + srv-b /databases 403 -> Failed + Partial.
        let mut fail_snap = base_snapshot();
        fail_snap.sql.servers.items = vec![
            json!({ "id": srv_a_id, "name": "nw-sql-a" }),
            json!({ "id": srv_b_id, "name": "nw-sql-b" }),
        ];
        fail_snap.sql.databases = vec![
            Listing {
                items: vec![json!({ "id": appdb_id, "name": "appdb" })],
                gap: None,
            },
            Listing {
                items: Vec::new(),
                gap: Some(SourceError::PermissionDenied),
            },
        ];
        fail_snap.sql.database_tde = vec![vec![Some(Ok(tde_disabled))], Vec::new()];
        let fail_check = eval_rule(&fail_snap, &params, SQL_TDE_ENABLED);
        assert_eq!(fail_check.outcome(), Outcome::Failed);
        assert_eq!(
            fail_check.collection().coverage.state(),
            CoverageState::Partial
        );
        let reasons = fail_check.collection().coverage.reasons();
        assert_eq!(reasons, [CoverageReason::MissingPermission]);
        assert_portable_fits_and_replays(&fail_check);

        // (b) srv-a appdb TDE Enabled + srv-b /databases 429 -> InsufficientEvidence + Partial.
        let mut ie_snap = fail_snap.clone();
        ie_snap.sql.databases[1].gap = Some(SourceError::RateLimited);
        ie_snap.sql.database_tde[0] = vec![Some(Ok(tde_enabled))];
        let ie_check = eval_rule(&ie_snap, &params, SQL_TDE_ENABLED);
        assert_eq!(ie_check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            ie_check.collection().coverage.state(),
            CoverageState::Partial
        );
        assert_eq!(
            ie_check.collection().coverage.reasons(),
            [CoverageReason::RateLimit]
        );
        assert_portable_fits_and_replays(&ie_check);

        // (c) srv-a observed + srv-b missing from databases vec -> InsufficientEvidence + Partial.
        let mut missing_vec_snap = ie_snap;
        missing_vec_snap.sql.databases.pop();
        missing_vec_snap.sql.database_tde.pop();
        let missing_check = eval_rule(&missing_vec_snap, &params, SQL_TDE_ENABLED);
        assert_eq!(missing_check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            missing_check.collection().coverage.state(),
            CoverageState::Partial
        );

        // (d) Nothing observed (single server /databases 403) -> stays Unknown.
        let mut unknown_snap = base_snapshot();
        unknown_snap.sql.servers.items = vec![json!({ "id": srv_a_id, "name": "nw-sql-a" })];
        unknown_snap.sql.databases = vec![Listing {
            items: Vec::new(),
            gap: Some(SourceError::PermissionDenied),
        }];
        unknown_snap.sql.database_tde = vec![Vec::new()];
        let unknown_check = eval_rule(&unknown_snap, &params, SQL_TDE_ENABLED);
        assert_eq!(unknown_check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            unknown_check.collection().coverage.state(),
            CoverageState::Unknown
        );
    }

    #[test]
    fn graph_rules_how_to_fix_clarifies_verify_and_setup_check_scope() {
        for catalog in [
            CATALOG_RBAC_NO_GUEST_OWNERS,
            CATALOG_RBAC_NO_DISABLED_ACCOUNTS,
        ] {
            let text = catalog.how_to_fix;
            assert!(text.contains("Verify connection"), "{}", catalog.rule.id);
            assert!(text.contains("Setup check"), "{}", catalog.rule.id);
            assert!(
                text.contains("Azure Resource Manager"),
                "{}",
                catalog.rule.id
            );
            assert!(text.contains(GRAPH_USER_READ_ALL), "{}", catalog.rule.id);
            assert!(
                text.contains("GroupMember.ReadBasic.All"),
                "{}",
                catalog.rule.id
            );
        }
    }

    #[test]
    fn owner_count_max_omits_zero_count_on_listing_gap_and_marks_partial_counts() {
        let params = Parameters::default();
        let sub_scope = format!("/subscriptions/{SUB_ID}");

        // 0 items read due to listing gap -> omit owner-count summary observation.
        let mut unread_snap = base_snapshot();
        unread_snap.subscription_role_assignments = Listing {
            items: Vec::new(),
            gap: Some(SourceError::PermissionDenied),
        };
        let unread_check = eval_rule(&unread_snap, &params, RBAC_OWNER_COUNT_MAX);
        assert_eq!(unread_check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            unread_check.collection().coverage.state(),
            CoverageState::Unknown
        );
        assert!(
            !unread_check
                .observations()
                .iter()
                .any(|obs| obs.key == "owner-count" || obs.detail.contains("0 distinct")),
            "unread listing must omit 0 distinct Owner count; got {:?}",
            unread_check.observations()
        );
        assert_portable_fits_and_replays(&unread_check);

        // Partial listing with 1 Owner read -> clearly label partial/incomplete count.
        let mut partial_snap = base_snapshot();
        let own1 = role_assignment("own-1", USER_1, "User", OWNER_GUID, &sub_scope);
        partial_snap.subscription_role_assignments = Listing {
            items: vec![own1],
            gap: Some(SourceError::PaginationGap),
        };
        let partial_check = eval_rule(&partial_snap, &params, RBAC_OWNER_COUNT_MAX);
        assert_eq!(partial_check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            partial_check.collection().coverage.state(),
            CoverageState::Partial
        );
        let summary = partial_check
            .observations()
            .iter()
            .find(|obs| obs.key == "owner-count")
            .expect("partial listing keeps labeled summary");
        let lower = summary.detail.to_ascii_lowercase();
        assert!(
            lower.contains("partial") || lower.contains("incomplete"),
            "partial owner count must be labeled partial/incomplete: {}",
            summary.detail
        );
        assert_portable_fits_and_replays(&partial_check);
    }

    #[test]
    fn sql_gap_details_show_real_names_and_arm_ids_without_loop_indices() {
        let params = Parameters::default();
        let srv_id = format!(
            "/subscriptions/{SUB_ID}/resourceGroups/nw-rg/providers/Microsoft.Sql/servers/nw-sql-01"
        );
        let master_id = format!("{srv_id}/databases/master");
        let appdb_id = format!("{srv_id}/databases/appdb");

        // SQL auditing gap + SQL databases listing gap.
        let mut snap = base_snapshot();
        snap.sql.servers.items = vec![json!({ "id": srv_id, "name": "nw-sql-01" })];
        snap.sql.auditing_settings = vec![Err(SourceError::PermissionDenied)];
        snap.sql.databases = vec![Listing {
            items: Vec::new(),
            gap: Some(SourceError::PermissionDenied),
        }];
        snap.sql.database_tde = vec![Vec::new()];

        let audit = eval_rule(&snap, &params, SQL_AUDITING_ENABLED);
        assert!(audit.observations().iter().any(|obs| {
            obs.detail.contains("nw-sql-01")
                && obs.detail.contains(&srv_id)
                && !obs.detail.contains("nw-sql-01-0")
        }));

        let tde_dbs = eval_rule(&snap, &params, SQL_TDE_ENABLED);
        assert!(tde_dbs.observations().iter().any(|obs| {
            obs.detail.contains("nw-sql-01")
                && obs.detail.contains(&srv_id)
                && !obs.detail.contains("nw-sql-01-0")
        }));

        // SQL TDE per-database gap (index 0 server, index 1 database).
        let mut tde_snap = base_snapshot();
        tde_snap.sql.servers.items = vec![json!({ "id": srv_id, "name": "nw-sql-01" })];
        tde_snap.sql.databases = vec![Listing {
            items: vec![
                json!({ "id": master_id, "name": "master" }),
                json!({ "id": appdb_id, "name": "appdb" }),
            ],
            gap: None,
        }];
        tde_snap.sql.database_tde = vec![vec![None, Some(Err(SourceError::RateLimited))]];

        let tde = eval_rule(&tde_snap, &params, SQL_TDE_ENABLED);
        assert!(tde.observations().iter().any(|obs| {
            obs.detail.contains("nw-sql-01/appdb")
                && obs.detail.contains(&appdb_id)
                && !obs.detail.contains("appdb-0-1")
        }));
    }

    #[test]
    fn graph_unavailable_uses_graph_specific_wording() {
        let params = Parameters::default();
        let sub_scope = format!("/subscriptions/{SUB_ID}");

        for include_err in [true, false] {
            let mut snap = base_snapshot();
            let own1 = role_assignment("own-1", USER_1, "User", OWNER_GUID, &sub_scope);
            snap.all_subscription_role_assignments.items = vec![own1];
            if include_err {
                snap.graph_users
                    .insert(USER_1.to_owned(), Err(SourceError::Unavailable));
            }
            for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
                let check = eval_rule(&snap, &params, rule);
                assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
                let reasons = check.collection().coverage.reasons();
                assert_eq!(reasons, [CoverageReason::SourceUnavailable]);
                assert!(
                    check
                        .observations()
                        .iter()
                        .any(|obs| obs.detail.contains("Microsoft Graph")),
                    "{} must mention Microsoft Graph",
                    rule.id
                );
                assert!(
                    !check
                        .observations()
                        .iter()
                        .any(|obs| obs.detail.contains("Azure could not be reached")),
                    "{} must not use ARM wording; got {:?}",
                    rule.id,
                    check.observations()
                );
            }
        }
    }
}
