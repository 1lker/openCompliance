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
        collect::{Snapshot, resource_name},
        source::SourceError,
    },
    connector_contract::{Outcome, RuleIdentity, catalog::CatalogRule},
};

/// Microsoft Graph application permission required to read `userType` and `accountEnabled`.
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
    "No sign-in-blocked (disabled) account keeps a role assignment.",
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
    how_to_fix: "Remove Owner role assignments from listed guest or external accounts in Access control (IAM). When evidence is insufficient, assign the connector's identity Reader on the subscription and grant Microsoft Graph application permission User.Read.All with tenant admin consent using deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        RBAC_NO_GUEST_OWNERS,
        "Lists all Azure RBAC role assignments applying to each configured subscription (at, above, and inside the subscription, including resource groups and individual resources), resolves the built-in Owner role definition, and reads userType from Microsoft Graph for each User holding Owner using application permission User.Read.All. Groups and service principals are recorded without expanding group membership.",
        "Every User principal holding Owner reports userType Member in Microsoft Graph (or no User holds Owner), with complete ARM and Microsoft Graph reads.",
        "At least one User principal holding Owner reports userType Guest in Microsoft Graph; each guest Owner and assignment scope are listed.",
        "Microsoft Graph application permission User.Read.All with admin consent is missing (403), a User Owner was deleted or not found in Graph (404), Graph or ARM credentials expired, requests were rate-limited, userType or principalType was omitted, the built-in Owner role definition could not be resolved, or a listing ended before its last page. Re-run deploy/azure/setup-read-only.sh to grant User.Read.All with admin consent and Reader on the subscription.",
    )],
};

pub const CATALOG_RBAC_NO_DISABLED_ACCOUNTS: CatalogRule = CatalogRule {
    rule: RBAC_NO_DISABLED_ACCOUNTS,
    resource_scope: "Azure RBAC role assignments for user accounts and their Microsoft Entra ID sign-in status in each configured Azure subscription.",
    how_to_fix: "Remove Azure RBAC role assignments from listed sign-in-blocked (disabled) accounts in Access control (IAM). When evidence is insufficient, assign the connector's identity Reader on the subscription and grant Microsoft Graph application permission User.Read.All with tenant admin consent using deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        RBAC_NO_DISABLED_ACCOUNTS,
        "Lists Azure RBAC role assignments at or above the subscription scope and reads accountEnabled from Microsoft Graph for each assigned User principal using application permission User.Read.All.",
        "Every assigned User principal reports accountEnabled true in Microsoft Graph (or no User holds a role assignment), with complete ARM and Microsoft Graph reads.",
        "At least one assigned User principal reports accountEnabled false in Microsoft Graph; each disabled account and its role assignment are listed.",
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

pub(crate) struct OwnerRoleMatcher {
    ids: HashSet<String>,
    names: HashSet<String>,
}

impl OwnerRoleMatcher {
    /// Resolves built-in `Owner` role definitions from ARM role definitions.
    pub(crate) fn resolve(role_definitions: &[Value]) -> Self {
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
    pub(crate) fn matches(&self, role_definition_id: &str) -> bool {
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
        other => format!(
            "Microsoft Graph could not read user {principal_id}: {}.",
            other.describe()
        ),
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
            eval.fact(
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

        eval.fact(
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
    if count_overflow {
        eval.undecided();
    } else if exceeds_max {
        eval.fail();
    } else if snapshot.subscription_role_assignments.gap.is_some()
        || snapshot.role_definitions.gap.is_some()
    {
        eval.undecided();
    }

    eval.fact(
        "owner-count".to_owned(),
        "Subscription Owner count",
        format!(
            "{distinct_count} distinct principal(s) hold Owner at or above subscription {} (maximum {max_owners}). Eligible (PIM) assignments are not returned by Role Assignments - List.",
            snapshot.subscription.id
        ),
    );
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

    let mut recorded_graph_gaps: HashSet<String> = HashSet::new();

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
            eval.fact(
                obs_key,
                "Owner assignment",
                format!(
                    "Owner assignment at scope {scope} omitted principalType, so guest status cannot be verified."
                ),
            );
            continue;
        };
        if principal_id.is_empty() {
            eval.undecided();
            eval.fact(
                obs_key,
                "Owner assignment",
                format!(
                    "Owner assignment ({principal_type}) at scope {scope} omitted principalId, so guest status cannot be verified."
                ),
            );
            continue;
        }
        if !principal_type.eq_ignore_ascii_case("User") {
            if principal_type.eq_ignore_ascii_case("Group")
                || principal_type.eq_ignore_ascii_case("ServicePrincipal")
                || principal_type.eq_ignore_ascii_case("Device")
            {
                eval.fact(
                    obs_key,
                    "Non-user Owner",
                    format!(
                        "Principal {principal_id} ({principal_type}) holds Owner at scope {scope}; non-user principal (group membership is not expanded)."
                    ),
                );
            } else {
                eval.undecided();
                eval.fact(
                    obs_key,
                    "Unresolved Owner principal",
                    format!(
                        "Owner assignment for principal {principal_id} at scope {scope} has principalType '{principal_type}', which may be a deleted or external principal and cannot be verified as non-guest."
                    ),
                );
            }
            continue;
        }

        match snapshot.graph_users.get(&principal_id) {
            Some(Ok(user)) => {
                let user_type = user["userType"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let upn_domain = user["userPrincipalName"]
                    .as_str()
                    .and_then(|upn| upn.rsplit_once('@').map(|(_, domain)| domain.trim()))
                    .filter(|domain| !domain.is_empty())
                    .unwrap_or("unknown domain");
                match user_type {
                    Some(ut) if ut.eq_ignore_ascii_case("Guest") => {
                        eval.fail();
                        eval.fact(
                            obs_key,
                            "Guest Owner",
                            format!(
                                "Principal {principal_id} ({principal_type}, userType {ut}, domain {upn_domain}) holds Owner at scope {scope}."
                            ),
                        );
                    }
                    Some(ut) if ut.eq_ignore_ascii_case("Member") => {
                        eval.fact(
                            obs_key,
                            "Owner account",
                            format!(
                                "Principal {principal_id} ({principal_type}, userType {ut}, domain {upn_domain}) holds Owner at scope {scope}."
                            ),
                        );
                    }
                    Some(ut) => {
                        eval.undecided();
                        eval.fact(
                            obs_key,
                            "Owner account",
                            format!(
                                "Microsoft Graph reported unrecognised userType '{ut}' for Owner user {principal_id} (domain {upn_domain}) at scope {scope}."
                            ),
                        );
                    }
                    None => {
                        eval.undecided();
                        eval.fact(
                            obs_key,
                            "Owner account",
                            format!(
                                "Microsoft Graph did not report userType for Owner user {principal_id} (domain {upn_domain}) at scope {scope}."
                            ),
                        );
                    }
                }
            }
            Some(Err(err)) => {
                eval.undecided();
                if recorded_graph_gaps.insert(principal_id.clone()) {
                    eval.partial_gap(
                        *err,
                        any_graph_read,
                        format!("gap-graph-user-{principal_id}"),
                        describe_graph_user_error(&principal_id, *err),
                    );
                }
            }
            None => {
                eval.undecided();
                if recorded_graph_gaps.insert(principal_id.clone()) {
                    eval.partial_gap(
                        SourceError::Unavailable,
                        any_graph_read,
                        format!("gap-graph-user-{principal_id}"),
                        format!(
                            "Microsoft Graph user profile for Owner {principal_id} could not be read: {}.",
                            SourceError::Unavailable.describe()
                        ),
                    );
                }
            }
        }
    }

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
    eval.gap(&snapshot.subscription_role_assignments, "role assignments");

    let role_names = role_name_map(&snapshot.role_definitions.items);
    let any_graph_read = snapshot
        .subscription_role_assignments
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
    let mut recorded_graph_gaps: HashSet<String> = HashSet::new();

    for (idx, assignment) in snapshot
        .subscription_role_assignments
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
            eval.fact(
                format!("user-role-{idx}-unknown"),
                "Role assignment",
                format!(
                    "Role assignment for {role_label} at scope {scope} omitted principalType, so account sign-in status cannot be verified."
                ),
            );
            continue;
        };
        if principal_id.is_empty() {
            eval.undecided();
            eval.fact(
                format!("user-role-{idx}-unknown"),
                "Role assignment",
                format!(
                    "Role assignment ({principal_type}) for {role_label} at scope {scope} omitted principalId, so account sign-in status cannot be verified."
                ),
            );
            continue;
        }
        if !principal_type.eq_ignore_ascii_case("User") {
            if !(principal_type.eq_ignore_ascii_case("Group")
                || principal_type.eq_ignore_ascii_case("ServicePrincipal")
                || principal_type.eq_ignore_ascii_case("ForeignGroup")
                || principal_type.eq_ignore_ascii_case("Device"))
            {
                eval.undecided();
                eval.fact(
                    format!("user-role-{idx}-{principal_id}"),
                    "Unresolved role principal",
                    format!(
                        "Role assignment for principal {principal_id} ({role_label}) at scope {scope} has principalType '{principal_type}', which may be a deleted principal and cannot be verified as enabled."
                    ),
                );
            }
            continue;
        }

        if !checked_inc(&mut checked_user_assignments) {
            eval.undecided();
        }
        let obs_key = format!("user-role-{idx}-{principal_id}");

        match snapshot.graph_users.get(&principal_id) {
            Some(Ok(user)) => {
                let upn = user["userPrincipalName"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown UPN");
                match user["accountEnabled"].as_bool() {
                    Some(false) => {
                        eval.fail();
                        eval.fact(
                            obs_key,
                            "Disabled user holds role",
                            format!(
                                "Disabled user {principal_id} ({upn}) holds {role_label} at scope {scope}."
                            ),
                        );
                    }
                    Some(true) => {
                        eval.fact(
                            obs_key,
                            "Enabled user role",
                            format!(
                                "Enabled user {principal_id} ({upn}) holds {role_label} at scope {scope}."
                            ),
                        );
                    }
                    None => {
                        eval.undecided();
                        eval.fact(
                            obs_key,
                            "User role assignment",
                            format!(
                                "Microsoft Graph did not report accountEnabled for user {principal_id} ({upn}) holding {role_label} at scope {scope}."
                            ),
                        );
                    }
                }
            }
            Some(Err(err)) => {
                eval.undecided();
                if recorded_graph_gaps.insert(principal_id.clone()) {
                    eval.partial_gap(
                        *err,
                        any_graph_read,
                        format!("gap-graph-user-{principal_id}"),
                        describe_graph_user_error(&principal_id, *err),
                    );
                }
            }
            None => {
                eval.undecided();
                if recorded_graph_gaps.insert(principal_id.clone()) {
                    eval.partial_gap(
                        SourceError::Unavailable,
                        any_graph_read,
                        format!("gap-graph-user-{principal_id}"),
                        format!(
                            "Microsoft Graph user profile for {principal_id} could not be read: {}.",
                            SourceError::Unavailable.describe()
                        ),
                    );
                }
            }
        }
    }

    if checked_user_assignments == 0
        && snapshot.subscription_role_assignments.gap.is_none()
        && eval.outcome == Outcome::Passed
    {
        eval.fact(
            "no-user-role-assignments".to_owned(),
            "User role assignments",
            format!(
                "No User role assignments were found at or above subscription {}.",
                snapshot.subscription.id
            ),
        );
    } else if snapshot.subscription_role_assignments.gap.is_some() {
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
        eval.missing_parameter("internetSourcePrefixes");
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
                    format!("gap-auditing settings of {name}-{idx}"),
                    format!(
                        "The auditing settings of {name}-{idx} could not be read: {}.",
                        err.describe()
                    ),
                );
                eval.undecided();
            }
            None => {
                eval.partial_gap(
                    SourceError::Unavailable,
                    any_auditing_read,
                    format!("gap-auditing settings of {name}-{idx}"),
                    format!(
                        "The auditing settings of {name}-{idx} could not be read: {}.",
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

    for (s_idx, server) in servers.items.iter().enumerate() {
        let server_name = resource_name(server);
        let (Some(dbs), Some(tde_list)) = (
            snapshot.sql.databases.get(s_idx),
            snapshot.sql.database_tde.get(s_idx),
        ) else {
            any_gap = true;
            eval.single_gap(
                SourceError::Unavailable,
                &format!("SQL databases of {server_name}-{s_idx}"),
            );
            eval.undecided();
            continue;
        };

        eval.gap(dbs, &format!("SQL databases of {server_name}-{s_idx}"));
        if dbs.gap.is_some() {
            any_gap = true;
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
                        format!("gap-TDE setting of {server_name}/{db_name}-{s_idx}-{d_idx}"),
                        format!(
                            "The TDE setting of {server_name}/{db_name}-{s_idx}-{d_idx} could not be read: {}.",
                            err.describe()
                        ),
                    );
                    eval.undecided();
                }
                _ => {
                    eval.partial_gap(
                        SourceError::Unavailable,
                        any_tde_read,
                        format!("gap-TDE setting of {server_name}/{db_name}-{s_idx}-{d_idx}"),
                        format!(
                            "The TDE setting of {server_name}/{db_name}-{s_idx}-{d_idx} could not be read: {}.",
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
