//! Access, identity, credential hygiene, and control-plane event rules (rules 1–11).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, NaiveDate, Utc};

use super::{
    AccessListEntry, ActivityEvent, CustomDbRole, EvalCtx, Facts, LeaverStanding, OrgUser,
    ServiceAccount, SourceError, access_entry, catalog, coverage_reason, database_user,
    error_detail, is_wildcard_cidr, parse_mongo_version, resource, slug,
};
use crate::connector_contract::leavers::leaver_key;
use crate::{
    connector_contract::{CheckResult, Coverage, CoverageReason, CoverageState, Outcome, Provider},
    hr_roster::{self, MatchKey},
    people_list,
};

const HIGH_PRIV_DB_ROLES: [&str; 3] = ["atlasAdmin", "readWriteAnyDatabase", "dbAdminAnyDatabase"];

pub(crate) const TRACKED_WEAKENING_PAIRS: [(&str, &str); 5] = [
    (
        "ORG_TWO_FACTOR_AUTH_OPTIONAL",
        "ORG_TWO_FACTOR_AUTH_REQUIRED",
    ),
    (
        "ORG_PUBLIC_API_ACCESS_LIST_NOT_REQUIRED",
        "ORG_PUBLIC_API_ACCESS_LIST_REQUIRED",
    ),
    (
        "ORG_EMPLOYEE_ACCESS_UNRESTRICTED",
        "ORG_EMPLOYEE_ACCESS_RESTRICTED",
    ),
    (
        "ORG_UI_IP_ACCESS_LIST_DISABLED",
        "ORG_UI_IP_ACCESS_LIST_ENABLED",
    ),
    (
        "ORG_SERVICE_ACCOUNT_SECRETS_EXPIRED",
        "ORG_SERVICE_ACCOUNT_SECRETS_NO_LONGER_EXPIRED",
    ),
];

/// Every rule about organization users looks at active or pending ones. A user Atlas returns without
/// a membership status, or without the roles `needs_roles` asks for, leaves the rule undecided
/// instead of dropping out of it.
fn users_unstated(
    ctx: &EvalCtx<'_>,
    facts: &mut Facts,
    coverage: Coverage,
    needs_roles: bool,
) -> Coverage {
    let unstated = ctx
        .inputs
        .org_users
        .iter()
        .filter(|user| {
            user.org_membership_status.trim().is_empty()
                || (needs_roles && user.org_roles.is_empty())
        })
        .count();
    if unstated == 0 {
        return coverage;
    }
    facts.push_gap(
        "gap-org-users-unstated",
        "Organization user details omitted",
        format!(
            "Atlas returned {unstated} organization user(s) without a membership status or organization roles, so they could not be judged."
        ),
        "GET /api/atlas/v2/orgs/{orgId}/users",
    );
    coverage.and(true, CoverageReason::NotStated)
}

/// Rule 1: `mongodb-atlas-org-mfa-required`.
pub(super) fn eval_org_mfa_required(ctx: &EvalCtx<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        catalog::ORG_MFA_REQUIRED_V1
    } else {
        catalog::ORG_MFA_REQUIRED
    };
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];

    if let Some(error) = ctx.inputs.org_settings_error {
        coverage = coverage.and(false, coverage_reason(error));
        facts.push_gap(
            "gap-org-settings",
            "Organization settings unreadable",
            error_detail(
                error,
                catalog::ORG_READ_ONLY,
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            ),
            catalog::SOURCE,
        );
        return ctx.finish(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Organization MFA enforcement could not be judged because organization settings were unreadable.".to_owned(),
        );
    }

    let mfa_required = ctx
        .inputs
        .org_settings
        .as_ref()
        .and_then(|settings| settings.multi_factor_auth_required);

    let Some(mfa_required) = mfa_required else {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push_gap(
            "gap-mfa-flag",
            "MFA setting omitted",
            "GET /api/atlas/v2/orgs/{orgId}/settings did not return multiFactorAuthRequired.",
            catalog::SOURCE,
        );
        return ctx.finish(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Organization MFA enforcement could not be judged because multiFactorAuthRequired was absent.".to_owned(),
        );
    };

    facts.push_pinned(
        "org-mfa-setting",
        "Organization MFA requirement",
        format!(
            "Organization {} has multiFactorAuthRequired = {mfa_required}.",
            ctx.inputs.org_id
        ),
        "GET /api/atlas/v2/orgs/{orgId}/settings",
    );

    let latest_without = latest_event(&ctx.inputs.mfa_events, "ORG_USERS_WITHOUT_MFA");
    let latest_all = latest_event(&ctx.inputs.mfa_events, "ALL_ORG_USERS_HAVE_MFA");
    if let Some(event) = latest_without {
        facts.push_at(
            "event-users-without-mfa",
            "Latest ORG_USERS_WITHOUT_MFA event",
            format!("Observed ORG_USERS_WITHOUT_MFA at {}.", event.created),
            "GET /api/atlas/v2/orgs/{orgId}/events",
            event.created,
        );
    }
    if let Some(event) = latest_all {
        facts.push_at(
            "event-all-users-mfa",
            "Latest ALL_ORG_USERS_HAVE_MFA event",
            format!("Observed ALL_ORG_USERS_HAVE_MFA at {}.", event.created),
            "GET /api/atlas/v2/orgs/{orgId}/events",
            event.created,
        );
    }

    if let Some(error) = ctx.inputs.mfa_events_error {
        coverage = coverage.and(true, coverage_reason(error));
        facts.push_gap(
            "gap-mfa-events",
            "Organization MFA events unreadable",
            error_detail(
                error,
                catalog::ORG_READ_ONLY,
                "GET /api/atlas/v2/orgs/{orgId}/events",
            ),
            catalog::SOURCE,
        );
    }

    if !mfa_required {
        return ctx.finish(
            rule,
            scope,
            None,
            coverage,
            Outcome::Failed,
            facts,
            "MongoDB Atlas organization does not require multi-factor authentication (multiFactorAuthRequired is false).".to_owned(),
        );
    }

    let unresolved_without = latest_without
        .is_some_and(|without| latest_all.is_none_or(|all| without.created >= all.created));
    if unresolved_without {
        facts.push_gap(
            "unresolved-mfa-gap",
            "Unresolved ORG_USERS_WITHOUT_MFA event",
            "multiFactorAuthRequired is true, but an ORG_USERS_WITHOUT_MFA event has no newer ALL_ORG_USERS_HAVE_MFA event and per-user MFA status is unavailable via Atlas Admin API v2.",
            "GET /api/atlas/v2/orgs/{orgId}/events",
        );
        return ctx.finish(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Organization requires MFA, but an unresolved ORG_USERS_WITHOUT_MFA event leaves per-user enrollment unconfirmed.".to_owned(),
        );
    }

    let outcome = if ctx.inputs.mfa_events_error.is_some() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = if outcome == Outcome::Passed {
        if v1 {
            "MongoDB Atlas organization requires MFA for all users with no unresolved ORG_USERS_WITHOUT_MFA events."
                .to_owned()
        } else {
            "MongoDB Atlas organization requires MFA for Atlas-managed users with no unresolved ORG_USERS_WITHOUT_MFA events (federated SSO users enforce MFA in their identity provider)."
                .to_owned()
        }
    } else {
        "Organization requires MFA, but MFA Activity Feed events could not be corroborated."
            .to_owned()
    };
    ctx.finish(rule, scope, None, coverage, outcome, facts, description)
}

fn latest_event<'a>(events: &'a [ActivityEvent], kind: &str) -> Option<&'a ActivityEvent> {
    events
        .iter()
        .filter(|event| event.event_type_name.eq_ignore_ascii_case(kind))
        .max_by_key(|event| event.created)
}

/// Rule 2: `mongodb-atlas-org-owners-bounded`.
pub(super) fn eval_org_owners_bounded(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];
    let observed_any = (ctx.inputs.org_users_error.is_none() || !ctx.inputs.org_users.is_empty())
        || (ctx.inputs.org_api_keys_error.is_none() || !ctx.inputs.org_api_keys.is_empty())
        || (ctx.inputs.org_service_accounts_error.is_none()
            || !ctx.inputs.org_service_accounts.is_empty());

    for (key, error, role, endpoint) in [
        (
            "gap-org-users",
            ctx.inputs.org_users_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/users",
        ),
        (
            "gap-org-api-keys",
            ctx.inputs.org_api_keys_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
        ),
        (
            "gap-org-service-accounts",
            ctx.inputs.org_service_accounts_error,
            catalog::ORG_READ_ONLY,
            "GET /api/atlas/v2/orgs/{orgId}/serviceAccounts",
        ),
    ] {
        if let Some(error) = error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                key,
                "Incomplete principal inventory",
                error_detail(error, role, endpoint),
                catalog::SOURCE,
            );
        }
    }

    let approved_humans: Option<BTreeSet<&str>> = ctx
        .params
        .approved_org_owner_usernames
        .as_ref()
        .map(|list| list.iter().map(String::as_str).collect());
    let approved_prog: BTreeSet<&str> = ctx
        .params
        .approved_owner_programmatic_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();

    coverage = users_unstated(ctx, &mut facts, coverage, true);
    let mut active_human_owners: Vec<&OrgUser> = ctx
        .inputs
        .org_users
        .iter()
        .filter(|user| {
            user.org_membership_status.eq_ignore_ascii_case("ACTIVE")
                && user
                    .org_roles
                    .iter()
                    .any(|assigned| assigned.eq_ignore_ascii_case("ORG_OWNER"))
        })
        .collect();
    active_human_owners.sort_by(|a, b| a.username.cmp(&b.username));

    let mut violations = 0usize;
    for user in &active_human_owners {
        let lower = user.username.trim().to_ascii_lowercase();
        let unapproved = approved_humans
            .as_ref()
            .is_some_and(|approved| !approved.contains(lower.as_str()));
        if unapproved {
            violations = violations.saturating_add(1);
            facts.push_failure(
                resource("org-user", &[&user.id], &user.username),
                format!("org-owner-user-{}", slug(&user.id)),
                "Unapproved ORG_OWNER user",
                format!(
                    "User {} ({}) holds ORG_OWNER (status: {}).",
                    user.username, user.id, user.org_membership_status
                ),
                "GET /api/atlas/v2/orgs/{orgId}/users",
            );
        } else {
            facts.push(
                format!("org-owner-user-{}", slug(&user.id)),
                "Active ORG_OWNER user",
                format!(
                    "User {} ({}) holds ORG_OWNER (status: {}).",
                    user.username, user.id, user.org_membership_status
                ),
                "GET /api/atlas/v2/orgs/{orgId}/users",
            );
        }
    }

    for key in &ctx.inputs.org_api_keys {
        if key
            .atlas_roles
            .iter()
            .any(|assignment| assignment.role_name.eq_ignore_ascii_case("ORG_OWNER"))
        {
            let approved = approved_prog.contains(key.id.as_str());
            if !approved {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("api-key", &[&key.id], &key.id),
                    format!("org-owner-apikey-{}", slug(&key.id)),
                    "Unapproved ORG_OWNER API key",
                    format!(
                        "Legacy API key {} ({}) holds ORG_OWNER.",
                        key.id,
                        key.desc.as_deref().unwrap_or("unnamed")
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
                );
            } else {
                facts.push(
                    format!("org-owner-apikey-{}", slug(&key.id)),
                    "Approved ORG_OWNER API key",
                    format!(
                        "Legacy API key {} ({}) holds ORG_OWNER.",
                        key.id,
                        key.desc.as_deref().unwrap_or("unnamed")
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
                );
            }
        }
    }

    for account in &ctx.inputs.org_service_accounts {
        if account
            .atlas_roles
            .iter()
            .any(|assigned| assigned.eq_ignore_ascii_case("ORG_OWNER"))
        {
            let approved = approved_prog.contains(account.client_id.as_str());
            if !approved {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("service-account", &[&account.client_id], &account.name),
                    format!("org-owner-sa-{}", slug(&account.client_id)),
                    "Unapproved ORG_OWNER Service Account",
                    format!(
                        "Service Account {} ({}) holds ORG_OWNER.",
                        account.name, account.client_id
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/serviceAccounts",
                );
            } else {
                facts.push(
                    format!("org-owner-sa-{}", slug(&account.client_id)),
                    "Approved ORG_OWNER Service Account",
                    format!(
                        "Service Account {} ({}) holds ORG_OWNER.",
                        account.name, account.client_id
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/serviceAccounts",
                );
            }
        }
    }

    if let Some(error) = ctx.inputs.groups_error {
        facts.push(
            "group-owners-context-groups-unreadable",
            "Project GROUP_OWNER context unavailable",
            format!(
                "Informational per-project GROUP_OWNER context could not list projects ({}); ORG_OWNER enforcement coverage is unaffected.",
                error_detail(
                    error,
                    catalog::ORG_MEMBER,
                    "GET /api/atlas/v2/orgs/{orgId}/groups",
                )
            ),
            catalog::SOURCE,
        );
    }

    let known_group_ids: BTreeSet<&str> = ctx
        .inputs
        .groups
        .iter()
        .map(|group| group.id.as_str())
        .collect();

    for group in &ctx.inputs.groups {
        if let Some(error) = group.users_error {
            facts.push(
                format!("group-owners-users-unreadable-{}", slug(&group.id)),
                "Project GROUP_OWNER human user context unavailable",
                format!(
                    "Informational GROUP_OWNER human user context for project {} ({}) could not be read ({}); ORG_OWNER enforcement coverage is unaffected.",
                    group.name,
                    group.id,
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!("GET /api/atlas/v2/groups/{}/users", group.id),
                    )
                ),
                catalog::SOURCE,
            );
        }
        if let Some(error) = group.service_accounts_error {
            facts.push(
                format!("group-owners-sa-unreadable-{}", slug(&group.id)),
                "Project GROUP_OWNER Service Account context unavailable",
                format!(
                    "Informational GROUP_OWNER Service Account context for project {} ({}) could not be read ({}); ORG_OWNER enforcement coverage is unaffected.",
                    group.name,
                    group.id,
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!("GET /api/atlas/v2/groups/{}/serviceAccounts", group.id),
                    )
                ),
                catalog::SOURCE,
            );
        }

        let mut group_owner_users: Vec<&str> = group
            .users
            .iter()
            .filter(|user| {
                user.atlas_roles
                    .iter()
                    .any(|assigned| assigned.eq_ignore_ascii_case("GROUP_OWNER"))
            })
            .map(|user| user.username.as_str())
            .collect();
        group_owner_users.sort_unstable();
        group_owner_users.dedup();

        let mut group_owner_sas: Vec<String> = group
            .service_accounts
            .iter()
            .filter(|account| {
                account
                    .atlas_roles
                    .iter()
                    .any(|assigned| assigned.eq_ignore_ascii_case("GROUP_OWNER"))
            })
            .map(|account| format!("{} ({})", account.name, account.client_id))
            .collect();
        group_owner_sas.sort();
        group_owner_sas.dedup();

        let mut group_owner_api_keys: Vec<String> = ctx
            .inputs
            .org_api_keys
            .iter()
            .filter(|key| {
                key.atlas_roles.iter().any(|assignment| {
                    assignment.role_name.eq_ignore_ascii_case("GROUP_OWNER")
                        && assignment.group_id.as_deref() == Some(group.id.as_str())
                })
            })
            .map(|key| format!("{} ({})", key.id, key.desc.as_deref().unwrap_or("unnamed")))
            .collect();
        group_owner_api_keys.sort();
        group_owner_api_keys.dedup();

        if !group_owner_users.is_empty()
            || !group_owner_sas.is_empty()
            || !group_owner_api_keys.is_empty()
        {
            let mut parts = Vec::new();
            if !group_owner_users.is_empty() {
                parts.push(format!("users: {}", group_owner_users.join(", ")));
            }
            if !group_owner_sas.is_empty() {
                parts.push(format!("serviceAccounts: {}", group_owner_sas.join(", ")));
            }
            if !group_owner_api_keys.is_empty() {
                parts.push(format!("apiKeys: {}", group_owner_api_keys.join(", ")));
            }
            facts.push(
                format!("group-owners-{}", slug(&group.id)),
                "Project GROUP_OWNER principals (informational)",
                format!(
                    "Project {} ({}) GROUP_OWNER principals — {} (informational context only; bounds and approval lists enforce ORG_OWNER).",
                    group.name,
                    group.id,
                    parts.join("; ")
                ),
                catalog::SOURCE,
            );
        }
    }

    let mut unlisted_group_api_keys: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for key in &ctx.inputs.org_api_keys {
        for assignment in &key.atlas_roles {
            if assignment.role_name.eq_ignore_ascii_case("GROUP_OWNER")
                && let Some(group_id) = assignment.group_id.as_deref()
                && !group_id.trim().is_empty()
                && !known_group_ids.contains(group_id)
            {
                unlisted_group_api_keys
                    .entry(group_id)
                    .or_default()
                    .push(format!(
                        "{} ({})",
                        key.id,
                        key.desc.as_deref().unwrap_or("unnamed")
                    ));
            }
        }
    }
    for (group_id, mut keys) in unlisted_group_api_keys {
        keys.sort();
        keys.dedup();
        facts.push(
            format!("group-owners-{}", slug(group_id)),
            "Project GROUP_OWNER principals (informational)",
            format!(
                "Project {group_id} GROUP_OWNER principals — apiKeys: {} (informational context only; bounds and approval lists enforce ORG_OWNER).",
                keys.join(", ")
            ),
            "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
        );
    }

    let owner_count = u32::try_from(active_human_owners.len()).unwrap_or(u32::MAX);
    let mut blocking_settings: Vec<&str> = Vec::new();
    let bounds = match (ctx.params.min_org_owners, ctx.params.max_org_owners) {
        (Some(min), Some(max)) if min <= max => {
            if owner_count > max {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    None,
                    "org-owner-bounds",
                    "ORG_OWNER count exceeds maximum",
                    format!(
                        "Active human ORG_OWNER count is {owner_count}, exceeding [{min}, {max}]."
                    ),
                    catalog::SOURCE,
                );
            } else if ctx.inputs.org_users_error.is_some() {
                // Never assert a lower-bound violation when org_users could not be read in full:
                // unreadable or unpaginated users could hold ORG_OWNER.
                facts.push_gap(
                    "org-owner-bounds",
                    "ORG_OWNER lower bound undecided",
                    format!(
                        "Observed {owner_count} active human ORG_OWNER(s), but GET /api/atlas/v2/orgs/{{orgId}}/users did not complete; lower bound {min} cannot be asserted."
                    ),
                    catalog::SOURCE,
                );
            } else if owner_count < min {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    None,
                    "org-owner-bounds",
                    "ORG_OWNER count below minimum",
                    format!("Active human ORG_OWNER count is {owner_count}, below [{min}, {max}]."),
                    catalog::SOURCE,
                );
            } else {
                facts.push_pinned(
                    "org-owner-bounds",
                    "ORG_OWNER count within bounds",
                    format!(
                        "Active human ORG_OWNER count is {owner_count}, within [{min}, {max}]."
                    ),
                    catalog::SOURCE,
                );
            }
            Some((min, max))
        }
        _ => {
            if violations == 0 {
                let observed = coverage.state() != CoverageState::Unknown;
                coverage = coverage.and(observed, CoverageReason::SettingNotSet);
            }
            match (ctx.params.min_org_owners, ctx.params.max_org_owners) {
                (Some(_), Some(_)) => {
                    blocking_settings.push("Minimum organization owners");
                    blocking_settings.push("Maximum organization owners");
                }
                _ => {
                    if ctx.params.min_org_owners.is_none() {
                        blocking_settings.push("Minimum organization owners");
                    }
                    if ctx.params.max_org_owners.is_none() {
                        blocking_settings.push("Maximum organization owners");
                    }
                }
            }
            facts.push_gap(
                "missing-org-owner-bounds",
                "Missing ORG_OWNER bounds",
                "Set both minOrgOwners and maxOrgOwners (with min <= max) to judge ORG_OWNER count bounds.",
                "Open Compliance parameters",
            );
            None
        }
    };

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if bounds.is_none() || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "Active human ORG_OWNER count ({owner_count}) is within bounds and no unapproved principals hold ORG_OWNER."
        ),
        Outcome::Failed => format!(
            "ORG_OWNER privilege check found {violations} violation(s) across {owner_count} active human owners and programmatic identities."
        ),
        _ => "ORG_OWNER bounds could not be decided due to unset bounds or incomplete principal listings.".to_owned(),
    };
    ctx.finish_with_blocking_settings(
        catalog::ORG_OWNERS_BOUNDED,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
        &blocking_settings,
    )
}

fn hr_roster_source_label(roster: &hr_roster::Roster, provider: Option<Provider>) -> String {
    match provider {
        Some(provider) => roster.source_label(provider),
        None if !roster.sources.is_empty() => hr_roster::format_provider_names(
            &roster
                .sources
                .iter()
                .map(|source| source.provider)
                .collect::<Vec<_>>(),
        ),
        None => "HR roster".to_owned(),
    }
}

fn hr_person_source_label(person: &hr_roster::Person, provider: Option<Provider>) -> String {
    match provider {
        Some(provider) => person.source_label(provider),
        None if !person.sources.is_empty() => person.source_label(Provider::Rippling),
        None => "HR roster".to_owned(),
    }
}

/// Rule 3: `mongodb-atlas-leavers-removed`.
pub(super) fn eval_leavers_removed(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];

    if !ctx.inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&ctx.inputs.hr_roster_conflicts);
        coverage = coverage.and(false, CoverageReason::SourceUnavailable);
        facts.push_gap(
            "gap-hr-roster",
            "Multiple HR sources",
            &detail,
            "Open Compliance HR roster",
        );
        return ctx.finish(
            catalog::LEAVERS_REMOVED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            detail,
        );
    }

    let Some(roster) = ctx.inputs.hr_roster.as_ref() else {
        coverage = coverage.and(false, CoverageReason::NoPeopleRoster);
        facts.push_gap(
            "gap-hr-roster",
            "No HR roster recorded",
            "This workspace has no people list. Choose a source of people under People, Source, and run this check again.",
            "Open Compliance HR roster",
        );
        return ctx.finish(
            catalog::LEAVERS_REMOVED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Leaver removal could not be judged because no HR people roster is recorded."
                .to_owned(),
        );
    };

    if !roster.complete {
        coverage = coverage.and(true, CoverageReason::PaginationGap);
        let detail = match ctx.inputs.hr_roster_provider {
            Some(provider) if !roster.sources.is_empty() => {
                hr_roster::incomplete_roster_detail(&hr_roster::Recorded {
                    provider,
                    roster: roster.clone(),
                })
            }
            _ => {
                "The latest HR people roster was not read in full, so leaver offboarding cannot be certified."
                    .to_owned()
            }
        };
        facts.push_gap(
            "gap-hr-roster-incomplete",
            "Incomplete HR roster",
            detail,
            "Open Compliance HR roster",
        );
        return ctx.finish(
            catalog::LEAVERS_REMOVED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Leaver removal could not be judged because the HR roster is incomplete.".to_owned(),
        );
    }

    let check_db_users = ctx.params.check_database_users == Some(true);
    let observed_any = (ctx.inputs.org_users_error.is_none() || !ctx.inputs.org_users.is_empty())
        || (check_db_users
            && ctx
                .inputs
                .groups
                .iter()
                .any(|g| g.database_users_error.is_none() || !g.database_users.is_empty()));

    if let Some(error) = ctx.inputs.org_users_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-org-users",
            "Organization users unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/users",
            ),
            catalog::SOURCE,
        );
    }

    if check_db_users {
        if let Some(error) = ctx.inputs.groups_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                "gap-groups",
                "Projects unreadable",
                error_detail(
                    error,
                    catalog::ORG_MEMBER,
                    "GET /api/atlas/v2/orgs/{orgId}/groups",
                ),
                catalog::SOURCE,
            );
        }
        for group in &ctx.inputs.groups {
            if let Some(error) = group.database_users_error {
                coverage = coverage.and(observed_any, coverage_reason(error));
                facts.push_gap(
                    format!("gap-db-users-{}", slug(&group.id)),
                    "Project database users unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!("GET /api/atlas/v2/groups/{}/databaseUsers", group.id),
                    ),
                    catalog::SOURCE,
                );
            }
        }
    }

    let Some(grace_days) = ctx.params.leaver_grace_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push_gap(
            "missing-leaver-grace-days",
            "Leaver grace days unset",
            "Set leaverGraceDays to judge whether departed personnel have been removed from MongoDB Atlas.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::LEAVERS_REMOVED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Leaver removal waits for leaverGraceDays to be configured.".to_owned(),
            &["Leaver grace days"],
        );
    };

    // A list kept by hand is named: only a member's confirmation vouches for it.
    let names_source =
        !roster.sources.is_empty() || ctx.inputs.hr_roster_provider == Some(people_list::PROVIDER);
    let roster_source = hr_roster_source_label(roster, ctx.inputs.hr_roster_provider);

    let mut roster_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &roster.people {
        if let Some(email) = person.key(MatchKey::WorkEmail) {
            let count = roster_email_counts.entry(email).or_default();
            *count = count.saturating_add(1);
        }
    }

    coverage = users_unstated(ctx, &mut facts, coverage, false);
    let mut atlas_by_email: BTreeMap<String, Vec<&OrgUser>> = BTreeMap::new();
    for user in &ctx.inputs.org_users {
        if user.org_membership_status.eq_ignore_ascii_case("ACTIVE")
            || user.org_membership_status.eq_ignore_ascii_case("PENDING")
        {
            let email = user.username.trim().to_ascii_lowercase();
            if !email.is_empty() {
                atlas_by_email.entry(email).or_default().push(user);
            }
        }
    }

    let mut db_users_by_email: BTreeMap<String, Vec<(&str, &super::DatabaseUser)>> =
        BTreeMap::new();
    if check_db_users {
        for group in &ctx.inputs.groups {
            for db_user in &group.database_users {
                let email = db_user.username.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    db_users_by_email
                        .entry(email)
                        .or_default()
                        .push((group.id.as_str(), db_user));
                }
            }
        }
    }

    let today = ctx.finished_at.date_naive();
    let conflicts = roster.conflicts.len();
    let mut failed_count = 0usize;
    let mut undecided_count = conflicts;
    let mut passed_count = 0usize;
    let mut not_due_count = 0usize;

    for person in roster
        .people
        .iter()
        .filter(|person| person.status == hr_roster::Status::Leaver)
    {
        let person_source = hr_person_source_label(person, ctx.inputs.hr_roster_provider);
        let Some(email) = person.key(MatchKey::WorkEmail) else {
            undecided_count = undecided_count.saturating_add(1);
            facts.push_gap(
                leaver_key(1, &person.id),
                "Leaver missing work email",
                format!(
                    "HR person {} ({person_source}) has status leaver with no work email (standing: {:?}).",
                    person.id,
                    LeaverStanding::NoWorkEmail
                ),
                person_source,
            );
            continue;
        };

        let roster_dups = roster_email_counts.get(&email).copied().unwrap_or(0) > 1;
        let org_matches = atlas_by_email.get(&email).map(Vec::as_slice).unwrap_or(&[]);
        let db_matches = db_users_by_email
            .get(&email)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let standing = if roster_dups || org_matches.len() > 1 {
            LeaverStanding::Ambiguous
        } else if org_matches.is_empty() && db_matches.is_empty() {
            LeaverStanding::NoAccount
        } else {
            match person.end_date {
                None => LeaverStanding::NoEndDate,
                Some(end_date) if is_past_grace(end_date, grace_days, today) => {
                    LeaverStanding::ActiveAfterGrace
                }
                Some(_) => LeaverStanding::NotDue,
            }
        };

        let match_note = if let Some(user) = org_matches.first() {
            format!(
                "Atlas org user {} (status {}, roles {:?})",
                user.id, user.org_membership_status, user.org_roles
            )
        } else if let Some((group_id, user)) = db_matches.first() {
            format!(
                "Atlas database user {} in project {group_id}",
                user.username
            )
        } else {
            "no matching Atlas account".to_owned()
        };

        let order = match standing {
            LeaverStanding::ActiveAfterGrace => 0,
            LeaverStanding::NotDue => 2,
            LeaverStanding::NoAccount => 3,
            LeaverStanding::NoEndDate | LeaverStanding::NoWorkEmail | LeaverStanding::Ambiguous => {
                1
            }
        };
        let key = leaver_key(order, &person.id);
        let label = format!("Leaver standing: {:?}", standing);
        let detail = format!(
            "HR leaver {} ({email}, end_date={:?}, source={person_source}): {match_note}.",
            person.id, person.end_date
        );
        let obs_source = if names_source {
            format!("{}; {person_source} person {}", catalog::SOURCE, person.id)
        } else {
            catalog::SOURCE.to_owned()
        };
        match standing {
            LeaverStanding::ActiveAfterGrace => {
                failed_count = failed_count.saturating_add(1);
                let mut accounts = org_matches
                    .iter()
                    .map(|user| resource("org-user", &[&user.id], &user.id))
                    .chain(
                        db_matches
                            .iter()
                            .map(|(group, user)| database_user(group, user)),
                    );
                facts.push_failure(accounts.next().flatten(), key, label, detail, obs_source);
                for account in accounts {
                    facts.record_resource(account);
                }
            }
            LeaverStanding::NoAccount => {
                passed_count = passed_count.saturating_add(1);
                facts.push(key, label, detail, obs_source);
            }
            LeaverStanding::NotDue => {
                not_due_count = not_due_count.saturating_add(1);
                facts.push(key, label, detail, obs_source);
            }
            LeaverStanding::NoEndDate | LeaverStanding::NoWorkEmail | LeaverStanding::Ambiguous => {
                undecided_count = undecided_count.saturating_add(1);
                facts.push_gap(key, label, detail, obs_source);
            }
        }
    }

    for obs in hr_roster::conflict_observations(&roster.conflicts, ctx.finished_at) {
        facts.push_gap(obs.key, obs.label, obs.detail, obs.source);
    }

    let summary_detail = if !names_source {
        format!(
            "Checked leavers with grace={grace_days}d (checkDatabaseUsers={check_db_users}): {passed_count} removed, {not_due_count} within grace, {failed_count} active past grace, {undecided_count} undecided."
        )
    } else if conflicts == 0 {
        format!(
            "Checked leavers from {roster_source} with grace={grace_days}d (checkDatabaseUsers={check_db_users}): {passed_count} removed, {not_due_count} within grace, {failed_count} active past grace, {undecided_count} undecided."
        )
    } else {
        format!(
            "Checked leavers from {roster_source} with grace={grace_days}d (checkDatabaseUsers={check_db_users}): {passed_count} removed, {not_due_count} within grace, {failed_count} active past grace, {undecided_count} undecided ({conflicts} conflicting HR record(s))."
        )
    };
    let summary_source = if names_source {
        format!("{}; {roster_source} people roster", catalog::SOURCE)
    } else {
        catalog::SOURCE.to_owned()
    };
    facts.push_pinned(
        "summary",
        "Leaver offboarding summary",
        summary_detail,
        summary_source,
    );

    let outcome = if failed_count > 0 {
        Outcome::Failed
    } else if undecided_count > 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else if passed_count > 0 {
        Outcome::Passed
    } else {
        Outcome::NotApplicable
    };

    let description = match outcome {
        Outcome::Failed => format!(
            "{failed_count} departed person(s) still hold MongoDB Atlas access past the {grace_days}-day grace period."
        ),
        Outcome::Passed => format!(
            "All {passed_count} due leaver(s) have been removed from MongoDB Atlas."
        ),
        Outcome::NotApplicable => {
            "Complete HR roster lists no leavers past the offboarding grace period.".to_owned()
        }
        Outcome::InsufficientEvidence => {
            "Leaver removal could not be fully verified due to undecided records or incomplete Atlas listings.".to_owned()
        }
    };

    ctx.finish(
        catalog::LEAVERS_REMOVED,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

fn is_past_grace(end_date: NaiveDate, grace_days: u32, today: NaiveDate) -> bool {
    end_date
        .checked_add_days(Days::new(u64::from(grace_days)))
        .is_some_and(|deadline| deadline < today)
}

/// Rule 4: `mongodb-atlas-org-api-access-list-required`.
pub(super) fn eval_org_api_access_list_required(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];
    let observed_any = ctx.inputs.org_settings.is_some()
        || (ctx.inputs.org_service_accounts_error.is_none()
            || !ctx.inputs.org_service_accounts.is_empty())
        || (ctx.inputs.org_api_keys_error.is_none() || !ctx.inputs.org_api_keys.is_empty())
        || ctx.inputs.groups.iter().any(|group| {
            group.service_accounts_error.is_none() || !group.service_accounts.is_empty()
        });

    let mut violations = 0usize;

    if let Some(error) = ctx.inputs.org_settings_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-org-settings",
            "Organization settings unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            ),
            catalog::SOURCE,
        );
    } else {
        match ctx
            .inputs
            .org_settings
            .as_ref()
            .and_then(|settings| settings.api_access_list_required)
        {
            Some(true) => facts.push_pinned(
                "api-access-list-required",
                "API IP access list required",
                "OrganizationSettings.apiAccessListRequired is true.",
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            ),
            Some(false) => {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    None,
                    "api-access-list-required",
                    "API IP access list not required",
                    "OrganizationSettings.apiAccessListRequired is false.",
                    "GET /api/atlas/v2/orgs/{orgId}/settings",
                );
            }
            None => {
                coverage = coverage.and(observed_any, CoverageReason::NotStated);
                facts.push_gap(
                    "gap-api-access-list-flag",
                    "API IP access list flag omitted",
                    "OrganizationSettings did not include apiAccessListRequired.",
                    catalog::SOURCE,
                );
            }
        }
    }

    for (key, error, role, endpoint) in [
        (
            "gap-org-sas",
            ctx.inputs.org_service_accounts_error,
            catalog::ORG_READ_ONLY,
            "GET /api/atlas/v2/orgs/{orgId}/serviceAccounts",
        ),
        (
            "gap-org-api-keys",
            ctx.inputs.org_api_keys_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
        ),
        (
            "gap-groups",
            ctx.inputs.groups_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/groups",
        ),
    ] {
        if let Some(error) = error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                key,
                "Credential inventory unreadable",
                error_detail(error, role, endpoint),
                catalog::SOURCE,
            );
        }
    }

    let mut checked_sa_ids: BTreeSet<&str> = BTreeSet::new();
    for account in &ctx.inputs.org_service_accounts {
        checked_sa_ids.insert(account.client_id.as_str());
        check_credential_access_list(
            &mut facts,
            &mut coverage,
            &mut violations,
            observed_any,
            "org-sa",
            &account.client_id,
            &account.access_list,
            account.access_list_error,
            catalog::ORG_READ_ONLY,
        );
    }
    for key in &ctx.inputs.org_api_keys {
        check_credential_access_list(
            &mut facts,
            &mut coverage,
            &mut violations,
            observed_any,
            "org-apikey",
            &key.id,
            &key.access_list,
            key.access_list_error,
            catalog::ORG_MEMBER,
        );
    }
    for group in &ctx.inputs.groups {
        if let Some(error) = group.service_accounts_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-group-sas-{}", slug(&group.id)),
                "Project Service Accounts unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/serviceAccounts", group.id),
                ),
                catalog::SOURCE,
            );
        }
        for account in &group.service_accounts {
            if !checked_sa_ids.insert(account.client_id.as_str()) {
                continue;
            }
            check_credential_access_list(
                &mut facts,
                &mut coverage,
                &mut violations,
                observed_any,
                &format!("group-{}-sa", slug(&group.id)),
                &account.client_id,
                &account.access_list,
                account.access_list_error,
                catalog::GROUP_READ_ONLY,
            );
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => "Organization requires API IP access lists and no Service Account or legacy API key allows /0 wildcard CIDRs.".to_owned(),
        Outcome::Failed => format!(
            "API IP access list check found {violations} violation(s) (disabled org requirement or /0 wildcard CIDR entries)."
        ),
        _ => "API IP access list enforcement could not be verified across all credentials.".to_owned(),
    };
    ctx.finish(
        catalog::ORG_API_ACCESS_LIST_REQUIRED,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_credential_access_list(
    facts: &mut Facts,
    coverage: &mut Coverage,
    violations: &mut usize,
    observed_any: bool,
    prefix: &str,
    credential_id: &str,
    entries: &[AccessListEntry],
    error: Option<SourceError>,
    role: &str,
) {
    if let Some(error) = error {
        *coverage = coverage.clone().and(observed_any, coverage_reason(error));
        facts.push_gap(
            format!("gap-{prefix}-{}", slug(credential_id)),
            "Credential API access list unreadable",
            error_detail(error, role, &format!("{prefix}/{credential_id}/accessList")),
            catalog::SOURCE,
        );
        return;
    }
    for entry in entries {
        if let Some(cidr) = entry.cidr_block.as_deref()
            && is_wildcard_cidr(cidr)
        {
            *violations = violations.saturating_add(1);
            facts.push_failure(
                access_entry(
                    if prefix == "org-apikey" {
                        "api-key-access-list"
                    } else {
                        "service-account-access-list"
                    },
                    credential_id,
                    cidr,
                ),
                format!("wildcard-{prefix}-{}-{}", slug(credential_id), slug(cidr)),
                "Wildcard API CIDR entry",
                format!("Credential {credential_id} ({prefix}) permits unrestricted CIDR {cidr}."),
                catalog::SOURCE,
            );
        }
    }
}

/// Rule 5: `mongodb-atlas-database-users-least-privilege`.
pub(super) fn eval_database_users_least_privilege(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    let observed_any = ctx.inputs.groups.iter().any(|group| {
        group.database_users_error.is_none()
            || !group.database_users.is_empty()
            || group.custom_db_roles_error.is_none()
            || !group.custom_db_roles.is_empty()
    });

    if let Some(error) = ctx.inputs.groups_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }

    let approved: BTreeSet<&str> = ctx
        .params
        .approved_privileged_db_users
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let require_scopes = ctx.params.require_explicit_scopes == Some(true);

    let mut violations = 0usize;
    let mut total_users = 0usize;

    for group in &ctx.inputs.groups {
        if let Some(error) = group.database_users_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-db-users-{}", slug(&group.id)),
                "Database users unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/databaseUsers", group.id),
                ),
                catalog::SOURCE,
            );
        }
        if let Some(error) = group.custom_db_roles_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-custom-roles-{}", slug(&group.id)),
                "Custom database roles unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/customDBRoles/roles", group.id),
                ),
                catalog::SOURCE,
            );
        }

        let privileged_custom = privileged_custom_roles(&group.custom_db_roles);

        for user in &group.database_users {
            total_users = total_users.saturating_add(1);
            let pair_key = format!("{}:{}", group.id, user.username);
            let is_approved =
                approved.contains(pair_key.as_str()) || approved.contains(user.username.as_str());

            let high_priv_held: Vec<&str> = user
                .atlas_roles
                .iter()
                .filter(|assigned| {
                    HIGH_PRIV_DB_ROLES
                        .iter()
                        .any(|high| assigned.role_name.eq_ignore_ascii_case(high))
                        || privileged_custom.contains(&assigned.role_name)
                })
                .map(|assigned| assigned.role_name.as_str())
                .collect();

            if !high_priv_held.is_empty() && !is_approved {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    database_user(&group.id, user),
                    format!("priv-db-user-{}-{}", slug(&group.id), slug(&user.username)),
                    "Unapproved high-privilege database user",
                    format!(
                        "Database user {} in project {} ({}) holds privileged role(s): {}.",
                        user.username,
                        group.name,
                        group.id,
                        high_priv_held.join(", ")
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/databaseUsers",
                );
            }

            if require_scopes && !is_approved && user.scopes.is_empty() {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    database_user(&group.id, user),
                    format!(
                        "unscoped-db-user-{}-{}",
                        slug(&group.id),
                        slug(&user.username)
                    ),
                    "Database user missing explicit cluster scopes",
                    format!(
                        "Database user {} in project {} ({}) defines no explicit scopes (project-wide access).",
                        user.username, group.name, group.id
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/databaseUsers",
                );
            }
        }
    }

    facts.push_pinned(
        "summary",
        "Database user least-privilege summary",
        format!(
            "Evaluated {total_users} database user(s) across {} project(s); {violations} violation(s) found.",
            ctx.inputs.groups.len()
        ),
        catalog::SOURCE,
    );

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {total_users} database user(s) follow least-privilege boundaries across {} project(s).",
            ctx.inputs.groups.len()
        ),
        Outcome::Failed => format!(
            "Database user least-privilege check found {violations} violation(s) across {total_users} user(s)."
        ),
        _ => "Database user least-privilege check could not read all projects, users, or custom roles.".to_owned(),
    };
    ctx.finish(
        catalog::DATABASE_USERS_LEAST_PRIVILEGE,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Computes the set of custom DB role names that transitively inherit a high-privilege built-in
/// role (`atlasAdmin`, `readWriteAnyDatabase`, or `dbAdminAnyDatabase`).
fn privileged_custom_roles(roles: &[CustomDbRole]) -> BTreeSet<String> {
    let by_name: BTreeMap<&str, &CustomDbRole> = roles
        .iter()
        .map(|custom| (custom.role_name.as_str(), custom))
        .collect();
    let mut privileged = BTreeSet::new();
    for custom in roles {
        let mut visited = BTreeSet::new();
        if inherits_high_priv(&custom.role_name, &by_name, &mut visited) {
            privileged.insert(custom.role_name.clone());
        }
    }
    privileged
}

fn inherits_high_priv<'a>(
    name: &'a str,
    by_name: &BTreeMap<&'a str, &'a CustomDbRole>,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if HIGH_PRIV_DB_ROLES
        .iter()
        .any(|high| name.eq_ignore_ascii_case(high))
    {
        return true;
    }
    if !visited.insert(name) {
        return false;
    }
    let Some(custom) = by_name.get(name) else {
        return false;
    };
    custom
        .inherited_roles
        .iter()
        .any(|inherited| inherits_high_priv(&inherited.role_name, by_name, visited))
}

/// Rule 6: `mongodb-atlas-org-users-allowed-domains`.
pub(super) fn eval_org_users_allowed_domains(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];

    if let Some(error) = ctx.inputs.org_users_error {
        coverage = coverage.and(!ctx.inputs.org_users.is_empty(), coverage_reason(error));
        facts.push_gap(
            "gap-org-users",
            "Organization users unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/users",
            ),
            catalog::SOURCE,
        );
    }

    let allowed_domains: BTreeSet<&str> = ctx
        .params
        .allowed_email_domains
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();

    if allowed_domains.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push_gap(
            "missing-allowed-domains",
            "Allowed email domains unset",
            "Configure allowedEmailDomains to verify organization user email domains.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::ORG_USERS_ALLOWED_DOMAINS,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Organization user domain compliance waits for allowedEmailDomains to be configured."
                .to_owned(),
            &["Allowed email domains"],
        );
    }

    let approved_external: BTreeSet<&str> = ctx
        .params
        .approved_external_usernames
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();

    coverage = users_unstated(ctx, &mut facts, coverage, false);
    let mut checked = 0usize;
    let mut violations = 0usize;
    for user in &ctx.inputs.org_users {
        if !(user.org_membership_status.eq_ignore_ascii_case("ACTIVE")
            || user.org_membership_status.eq_ignore_ascii_case("PENDING"))
        {
            continue;
        }
        checked = checked.saturating_add(1);
        let lower = user.username.trim().to_ascii_lowercase();
        if approved_external.contains(lower.as_str()) {
            continue;
        }
        let domain = lower.rsplit_once('@').map(|(_, domain)| domain);
        if domain.is_none_or(|domain| !allowed_domains.contains(domain)) {
            violations = violations.saturating_add(1);
            facts.push_failure(
                resource("org-user", &[&user.id], &user.username),
                format!("unapproved-domain-{}", slug(&user.id)),
                "Out-of-domain organization user",
                format!(
                    "User {} ({}, status {}) uses email domain '{}' outside allowedEmailDomains.",
                    user.username,
                    user.id,
                    user.org_membership_status,
                    domain.unwrap_or("<none>")
                ),
                "GET /api/atlas/v2/orgs/{orgId}/users",
            );
        }
    }

    facts.push_pinned(
        "summary",
        "Organization email domain summary",
        format!(
            "Checked {checked} ACTIVE/PENDING organization user(s) against {} allowed domain(s); {violations} out-of-domain user(s).",
            allowed_domains.len()
        ),
        "GET /api/atlas/v2/orgs/{orgId}/users",
    );

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {checked} ACTIVE/PENDING organization user(s) belong to approved corporate domains."
        ),
        Outcome::Failed => format!(
            "{violations} organization user(s) belong to unapproved email domains."
        ),
        _ => "Organization user email domains could not be verified because user listing was incomplete.".to_owned(),
    };
    ctx.finish(
        catalog::ORG_USERS_ALLOWED_DOMAINS,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 7: `mongodb-atlas-inactive-users-and-stale-invites`.
pub(super) fn eval_inactive_users_and_stale_invites(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];

    if let Some(error) = ctx.inputs.org_users_error {
        coverage = coverage.and(!ctx.inputs.org_users.is_empty(), coverage_reason(error));
        facts.push_gap(
            "gap-org-users",
            "Organization users unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/users",
            ),
            catalog::SOURCE,
        );
    }

    let (Some(max_inactive_days), Some(max_invite_days)) = (
        ctx.params.max_user_inactivity_days,
        ctx.params.max_pending_invite_days,
    ) else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = Vec::new();
        if ctx.params.max_user_inactivity_days.is_none() {
            blocking_settings.push("Maximum user inactivity days");
        }
        if ctx.params.max_pending_invite_days.is_none() {
            blocking_settings.push("Maximum pending invitation age");
        }
        facts.push_gap(
            "missing-inactivity-params",
            "Inactivity thresholds unset",
            "Set both maxUserInactivityDays and maxPendingInviteDays to evaluate dormant users and stale invitations.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::INACTIVE_USERS_AND_STALE_INVITES,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Dormant user and stale invite check waits for maxUserInactivityDays and maxPendingInviteDays.".to_owned(),
            &blocking_settings,
        );
    };

    let exempt: BTreeSet<&str> = ctx
        .params
        .exempt_usernames
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let max_inactive = Duration::try_days(i64::from(max_inactive_days)).unwrap_or(Duration::MAX);
    let max_invite = Duration::try_days(i64::from(max_invite_days)).unwrap_or(Duration::MAX);
    let now = ctx.inputs.observed_at;

    let mut violations = 0usize;
    let mut undecided = 0usize;
    coverage = users_unstated(ctx, &mut facts, coverage, false);
    let mut active_checked = 0usize;
    let mut pending_checked = 0usize;

    for user in &ctx.inputs.org_users {
        let lower = user.username.trim().to_ascii_lowercase();
        if exempt.contains(lower.as_str()) {
            continue;
        }
        if user.org_membership_status.eq_ignore_ascii_case("ACTIVE") {
            active_checked = active_checked.saturating_add(1);
            match user.last_auth {
                Some(last_auth) => {
                    if now.signed_duration_since(last_auth) > max_inactive {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            resource("org-user", &[&user.id], &user.username),
                            format!("dormant-user-{}", slug(&user.id)),
                            "Dormant active user",
                            format!(
                                "Active user {} ({}) last authenticated at {}, exceeding {} day(s).",
                                user.username, user.id, last_auth, max_inactive_days
                            ),
                            "GET /api/atlas/v2/orgs/{orgId}/users",
                        );
                    }
                }
                None => {
                    let newly_added = user
                        .created_at
                        .is_some_and(|created| now.signed_duration_since(created) <= max_inactive);
                    if !newly_added {
                        undecided = undecided.saturating_add(1);
                        facts.push_gap(
                            format!("unknown-auth-{}", slug(&user.id)),
                            "Missing lastAuth telemetry",
                            format!(
                                "Active user {} ({}) has no lastAuth timestamp and is not newly created within {} day(s).",
                                user.username, user.id, max_inactive_days
                            ),
                            "GET /api/atlas/v2/orgs/{orgId}/users",
                        );
                    }
                }
            }
        } else if user.org_membership_status.eq_ignore_ascii_case("PENDING") {
            pending_checked = pending_checked.saturating_add(1);
            match user.invitation_created_at {
                Some(created) => {
                    if now.signed_duration_since(created) > max_invite {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            resource("org-user", &[&user.id], &user.username),
                            format!("stale-invite-{}", slug(&user.id)),
                            "Stale pending invitation",
                            format!(
                                "Pending invitation for {} ({}) created at {} exceeds {} day(s).",
                                user.username, user.id, created, max_invite_days
                            ),
                            "GET /api/atlas/v2/orgs/{orgId}/users",
                        );
                    }
                }
                None => {
                    undecided = undecided.saturating_add(1);
                    facts.push_gap(
                        format!("unknown-invite-{}", slug(&user.id)),
                        "Missing invitation timestamp",
                        format!(
                            "Pending invitation for {} ({}) omitted invitationCreatedAt.",
                            user.username, user.id
                        ),
                        "GET /api/atlas/v2/orgs/{orgId}/users",
                    );
                }
            }
        }
    }

    facts.push_pinned(
        "summary",
        "User activity and invitation summary",
        format!(
            "Checked {active_checked} active user(s) (limit {max_inactive_days}d) and {pending_checked} pending invitation(s) (limit {max_invite_days}d): {violations} violation(s), {undecided} undecided."
        ),
        "GET /api/atlas/v2/orgs/{orgId}/users",
    );

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if undecided > 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {active_checked} active user(s) and {pending_checked} pending invitation(s) are within configured limits."
        ),
        Outcome::Failed => {
            format!("Found {violations} dormant user(s) or stale pending invitation(s).")
        }
        _ => "User inactivity and invitation age could not be fully verified.".to_owned(),
    };
    ctx.finish(
        catalog::INACTIVE_USERS_AND_STALE_INVITES,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 8: `mongodb-atlas-service-account-secret-hygiene`.
pub(super) fn eval_service_account_secret_hygiene(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];
    let observed_any = ctx.inputs.org_settings.is_some()
        || (ctx.inputs.org_service_accounts_error.is_none()
            || !ctx.inputs.org_service_accounts.is_empty())
        || (ctx.inputs.org_api_keys_error.is_none() || !ctx.inputs.org_api_keys.is_empty())
        || ctx.inputs.groups.iter().any(|group| {
            group.service_accounts_error.is_none() || !group.service_accounts.is_empty()
        });

    for (key, error, role, endpoint) in [
        (
            "gap-org-settings",
            ctx.inputs.org_settings_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        ),
        (
            "gap-org-sas",
            ctx.inputs.org_service_accounts_error,
            catalog::ORG_READ_ONLY,
            "GET /api/atlas/v2/orgs/{orgId}/serviceAccounts",
        ),
        (
            "gap-org-api-keys",
            ctx.inputs.org_api_keys_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
        ),
        (
            "gap-groups",
            ctx.inputs.groups_error,
            catalog::ORG_MEMBER,
            "GET /api/atlas/v2/orgs/{orgId}/groups",
        ),
    ] {
        if let Some(error) = error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                key,
                "Credential hygiene source unreadable",
                error_detail(error, role, endpoint),
                catalog::SOURCE,
            );
        }
    }

    let (Some(max_validity_hours), Some(max_age_days)) = (
        ctx.params.max_secret_validity_hours,
        ctx.params.max_secret_age_days,
    ) else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = Vec::new();
        if ctx.params.max_secret_validity_hours.is_none() {
            blocking_settings.push("Maximum secret validity");
        }
        if ctx.params.max_secret_age_days.is_none() {
            blocking_settings.push("Maximum secret age");
        }
        facts.push_gap(
            "missing-secret-hygiene-params",
            "Secret hygiene limits unset",
            "Set both maxSecretValidityHours and maxSecretAgeDays to evaluate Service Account secret hygiene.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::SERVICE_ACCOUNT_SECRET_HYGIENE,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Service Account secret hygiene waits for maxSecretValidityHours and maxSecretAgeDays."
                .to_owned(),
            &blocking_settings,
        );
    };

    let mut violations = 0usize;
    let mut undecided = 0usize;
    let now = ctx.inputs.observed_at;
    let max_age = Duration::try_days(i64::from(max_age_days)).unwrap_or(Duration::MAX);
    let max_unused = ctx
        .params
        .max_unused_secret_days
        .map(|days| Duration::try_days(i64::from(days)).unwrap_or(Duration::MAX));

    if let Some(settings) = &ctx.inputs.org_settings {
        match settings.max_service_account_secret_validity_in_hours {
            Some(cap) if cap <= max_validity_hours => facts.push_pinned(
                "org-secret-validity-cap",
                "Service Account secret validity cap",
                format!(
                    "Organization maxServiceAccountSecretValidityInHours is {cap}h (limit {max_validity_hours}h)."
                ),
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            ),
            Some(cap) => {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    None,
                    "org-secret-validity-cap",
                    "Service Account secret validity cap too high",
                    format!(
                        "Organization maxServiceAccountSecretValidityInHours is {cap}h, exceeding {max_validity_hours}h."
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/settings",
                );
            }
            None => {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    None,
                    "org-secret-validity-cap",
                    "Service Account secret validity cap unset",
                    "OrganizationSettings.maxServiceAccountSecretValidityInHours is not configured.",
                    "GET /api/atlas/v2/orgs/{orgId}/settings",
                );
            }
        }
    }

    // Deduplicate Service Accounts by `client_id` across organization and project listings so a
    // Service Account visible in both is evaluated once rather than double-counted.
    let mut seen_sa_client_ids: BTreeSet<&str> = BTreeSet::new();
    for account in &ctx.inputs.org_service_accounts {
        if !seen_sa_client_ids.insert(account.client_id.as_str()) {
            continue;
        }
        evaluate_sa_secrets(
            &mut facts,
            &mut coverage,
            &mut violations,
            observed_any,
            "org",
            account,
            now,
            max_age,
            max_age_days,
            max_unused,
            ctx.params.max_unused_secret_days,
        );
    }

    for group in &ctx.inputs.groups {
        if let Some(error) = group.service_accounts_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-group-sas-{}", slug(&group.id)),
                "Project Service Accounts unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/serviceAccounts", group.id),
                ),
                catalog::SOURCE,
            );
        }
        for account in &group.service_accounts {
            if !seen_sa_client_ids.insert(account.client_id.as_str()) {
                continue;
            }
            evaluate_sa_secrets(
                &mut facts,
                &mut coverage,
                &mut violations,
                observed_any,
                &format!("group-{}", slug(&group.id)),
                account,
                now,
                max_age,
                max_age_days,
                max_unused,
                ctx.params.max_unused_secret_days,
            );
        }
    }

    let approved_legacy: BTreeSet<&str> = ctx
        .params
        .approved_legacy_api_key_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();

    for key in &ctx.inputs.org_api_keys {
        if !approved_legacy.contains(key.id.as_str()) {
            violations = violations.saturating_add(1);
            facts.push_failure(
                resource("api-key", &[&key.id], &key.id),
                format!("legacy-apikey-{}", slug(&key.id)),
                "Unapproved legacy HTTP Digest API key",
                format!(
                    "Legacy Programmatic API key {} ({}) is not listed in approvedLegacyApiKeyIds.",
                    key.id,
                    key.desc.as_deref().unwrap_or("unnamed")
                ),
                "GET /api/atlas/v2/orgs/{orgId}/apiKeys",
            );
            continue;
        }
        if let Some(error) = key.access_list_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-apikey-al-{}", slug(&key.id)),
                "Legacy API key access list unreadable",
                error_detail(
                    error,
                    catalog::ORG_MEMBER,
                    &format!(
                        "GET /api/atlas/v2/orgs/{{orgId}}/apiKeys/{}/accessList",
                        key.id
                    ),
                ),
                catalog::SOURCE,
            );
        } else if key.access_list.is_empty() {
            undecided = undecided.saturating_add(1);
            facts.push_gap(
                format!("legacy-apikey-no-al-{}", slug(&key.id)),
                "Approved legacy API key has no access list dates",
                format!(
                    "Approved legacy API key {} has an empty access list; Atlas Admin API v2 omits key-level creation and last-used timestamps.",
                    key.id
                ),
                "GET /api/atlas/v2/orgs/{orgId}/apiKeys/{apiUserId}/accessList",
            );
        } else if let Some(limit) = max_unused {
            for entry in &key.access_list {
                match entry.last_used.or(entry.created) {
                    Some(ts) if now.signed_duration_since(ts) > limit => {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            entry.resource("api-key-access-list", &key.id),
                            format!("dormant-apikey-entry-{}", slug(&key.id)),
                            "Dormant legacy API key access list entry",
                            format!(
                                "Approved legacy API key {} has access list entry last active at {}, exceeding {} day(s).",
                                key.id,
                                ts,
                                ctx.params.max_unused_secret_days.unwrap_or_default()
                            ),
                            "GET /api/atlas/v2/orgs/{orgId}/apiKeys/{apiUserId}/accessList",
                        );
                    }
                    Some(_) => {}
                    None => {
                        coverage = coverage.and(observed_any, CoverageReason::NotStated);
                        facts.push_gap(
                            format!("missing-apikey-ts-{}", slug(&key.id)),
                            "Legacy API key access list entry missing timestamps",
                            format!(
                                "Approved legacy API key {} has an access list entry omitting both lastUsed and created timestamps.",
                                key.id
                            ),
                            "GET /api/atlas/v2/orgs/{orgId}/apiKeys/{apiUserId}/accessList",
                        );
                    }
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if undecided > 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => "Service Account secret validity cap, secret rotation, and legacy API key controls meet policy.".to_owned(),
        Outcome::Failed => format!(
            "Service Account secret hygiene check found {violations} violation(s)."
        ),
        _ => "Service Account secret hygiene could not be fully verified.".to_owned(),
    };
    ctx.finish(
        catalog::SERVICE_ACCOUNT_SECRET_HYGIENE,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_sa_secrets(
    facts: &mut Facts,
    coverage: &mut Coverage,
    violations: &mut usize,
    observed_any: bool,
    scope_prefix: &str,
    account: &ServiceAccount,
    now: DateTime<Utc>,
    max_age: Duration,
    max_age_days: u32,
    max_unused: Option<Duration>,
    max_unused_days: Option<u32>,
) {
    for secret in &account.secrets {
        match secret.expires_at {
            Some(expires_at) if expires_at <= now => {
                *violations = violations.saturating_add(1);
                facts.push_failure(
                    resource(
                        "service-account-secret",
                        &[&account.client_id, &secret.id],
                        &secret.id,
                    ),
                    format!(
                        "expired-secret-{scope_prefix}-{}-{}",
                        slug(&account.client_id),
                        slug(&secret.id)
                    ),
                    "Expired Service Account secret",
                    format!(
                        "Service Account {} ({}) secret {} expired at {expires_at}.",
                        account.name, account.client_id, secret.id
                    ),
                    catalog::SOURCE,
                );
            }
            Some(_) => {}
            None => {
                *coverage = coverage
                    .clone()
                    .and(observed_any, CoverageReason::NotStated);
                facts.push_gap(
                    format!(
                        "missing-expires-{scope_prefix}-{}-{}",
                        slug(&account.client_id),
                        slug(&secret.id)
                    ),
                    "Service Account secret expiry omitted",
                    format!(
                        "Service Account {} ({}) secret {} omitted expiresAt.",
                        account.name, account.client_id, secret.id
                    ),
                    catalog::SOURCE,
                );
            }
        }
        match secret.created_at {
            Some(created_at) if now.signed_duration_since(created_at) > max_age => {
                *violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("service-account-secret", &[&account.client_id, &secret.id], &secret.id),
                    format!(
                        "aged-secret-{scope_prefix}-{}-{}",
                        slug(&account.client_id),
                        slug(&secret.id)
                    ),
                    "Aged Service Account secret",
                    format!(
                        "Service Account {} ({}) secret {} created at {created_at} exceeds maxSecretAgeDays ({max_age_days}d).",
                        account.name, account.client_id, secret.id
                    ),
                    catalog::SOURCE,
                );
            }
            Some(_) => {}
            None => {
                *coverage = coverage
                    .clone()
                    .and(observed_any, CoverageReason::NotStated);
                facts.push_gap(
                    format!(
                        "missing-created-{scope_prefix}-{}-{}",
                        slug(&account.client_id),
                        slug(&secret.id)
                    ),
                    "Service Account secret creation timestamp omitted",
                    format!(
                        "Service Account {} ({}) secret {} omitted createdAt.",
                        account.name, account.client_id, secret.id
                    ),
                    catalog::SOURCE,
                );
            }
        }
        if let Some(limit) = max_unused {
            match secret.last_used_at.or(secret.created_at) {
                Some(reference) if now.signed_duration_since(reference) > limit => {
                    *violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("service-account-secret", &[&account.client_id, &secret.id], &secret.id),
                        format!(
                            "unused-secret-{scope_prefix}-{}-{}",
                            slug(&account.client_id),
                            slug(&secret.id)
                        ),
                        "Unused Service Account secret",
                        format!(
                            "Service Account {} ({}) secret {} was last used/created at {reference}, exceeding {} day(s).",
                            account.name,
                            account.client_id,
                            secret.id,
                            max_unused_days.unwrap_or_default()
                        ),
                        catalog::SOURCE,
                    );
                }
                Some(_) => {}
                None => {
                    *coverage = coverage
                        .clone()
                        .and(observed_any, CoverageReason::NotStated);
                    facts.push_gap(
                        format!(
                            "missing-lastused-{scope_prefix}-{}-{}",
                            slug(&account.client_id),
                            slug(&secret.id)
                        ),
                        "Service Account secret usage timestamp omitted",
                        format!(
                            "Service Account {} ({}) secret {} omitted both lastUsedAt and createdAt.",
                            account.name, account.client_id, secret.id
                        ),
                        catalog::SOURCE,
                    );
                }
            }
        }
    }
}

/// Rule 9: `mongodb-atlas-database-users-auth-method`.
pub(super) fn eval_database_users_auth_method(ctx: &EvalCtx<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        catalog::DATABASE_USERS_AUTH_METHOD_V1
    } else {
        catalog::DATABASE_USERS_AUTH_METHOD
    };
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    let observed_any = if v1 {
        ctx.inputs.groups.iter().any(|group| {
            group.clusters_error.is_none()
                || !group.clusters.is_empty()
                || group.flex_clusters_error.is_none()
                || !group.flex_clusters.is_empty()
                || group.database_users_error.is_none()
                || !group.database_users.is_empty()
        })
    } else {
        ctx.inputs
            .groups
            .iter()
            .any(|group| group.database_users_error.is_none() || !group.database_users.is_empty())
    };

    if let Some(error) = ctx.inputs.groups_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }

    let approved_scram: BTreeSet<&str> = ctx
        .params
        .approved_scram_db_users
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let now = ctx.inputs.observed_at;

    let mut violations = 0usize;
    let mut undecided = 0usize;
    let mut evaluated_projects = 0usize;
    let mut ineligible_projects = 0usize;
    let mut missing_cert_days = false;

    // Passwordless `$external` database authentication via X.509 Certificates or AWS IAM is
    // supported across Free (`M0`), Flex, and `M10+` clusters alike (Workforce/Workload OIDC
    // additionally requires `M10+` on MongoDB 7.0.11+, and LDAP requires `M10+` and is deprecated
    // starting in MongoDB 8.0). `@2` evaluates every readable project regardless of cluster tier;
    // `@1` preserves the pre-IAN-549 M10+ (7.0.11+) tier gate for offline replay.
    for group in &ctx.inputs.groups {
        if v1 {
            if let Some(error) = group.clusters_error {
                coverage = coverage.and(observed_any, coverage_reason(error));
                facts.push_gap(
                    format!("gap-clusters-{}", slug(&group.id)),
                    "Project clusters unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!("GET /api/atlas/v2/groups/{}/clusters", group.id),
                    ),
                    catalog::SOURCE,
                );
            }
            if let Some(error) = group.flex_clusters_error {
                coverage = coverage.and(observed_any, coverage_reason(error));
                facts.push_gap(
                    format!("gap-flex-{}", slug(&group.id)),
                    "Project Flex clusters unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!("GET /api/atlas/v2/groups/{}/flexClusters", group.id),
                    ),
                    catalog::SOURCE,
                );
            }
        }
        if let Some(error) = group.database_users_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-db-users-{}", slug(&group.id)),
                "Project database users unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/databaseUsers", group.id),
                ),
                catalog::SOURCE,
            );
        } else if !v1 {
            evaluated_projects = evaluated_projects.saturating_add(1);
        }

        // Check managed X.509 certificates regardless of cluster tier.
        for user in &group.database_users {
            if user.x509_type.eq_ignore_ascii_case("MANAGED") {
                if let Some(&error) = group.user_certs_errors.get(&user.username) {
                    coverage = coverage.and(true, coverage_reason(error));
                    facts.push_gap(
                        format!("gap-certs-{}-{}", slug(&group.id), slug(&user.username)),
                        "Managed X.509 certificates unreadable",
                        error_detail(
                            error,
                            catalog::GROUP_READ_ONLY,
                            &format!(
                                "GET /api/atlas/v2/groups/{}/databaseUsers/{}/certs",
                                group.id, user.username
                            ),
                        ),
                        catalog::SOURCE,
                    );
                    continue;
                }
                let Some(min_days) = ctx.params.min_cert_days_remaining else {
                    undecided = undecided.saturating_add(1);
                    missing_cert_days = true;
                    let observed = coverage.state() != CoverageState::Unknown;
                    coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                    facts.push_gap(
                        format!("missing-cert-days-{}", slug(&user.username)),
                        "Certificate validity threshold unset",
                        format!(
                            "Set minCertDaysRemaining to judge Atlas-managed X.509 certificates for {}.",
                            user.username
                        ),
                        "Open Compliance parameters",
                    );
                    continue;
                };
                let threshold = Duration::try_days(i64::from(min_days)).unwrap_or(Duration::MAX);
                let certs = group
                    .user_certs
                    .get(&user.username)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for cert in certs {
                    match cert.not_after {
                        Some(not_after) if not_after.signed_duration_since(now) < threshold => {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                database_user(&group.id, user),
                                format!(
                                    "expiring-cert-{}-{}-{}",
                                    slug(&group.id),
                                    slug(&user.username),
                                    slug(&cert.id)
                                ),
                                "Expiring Atlas-managed X.509 certificate",
                                format!(
                                    "Certificate {} for database user {} in project {} expires at {} (< {min_days} day(s) remaining).",
                                    cert.id, user.username, group.name, not_after
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/databaseUsers/{username}/certs",
                            );
                        }
                        Some(_) => {}
                        None => {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!(
                                    "unknown-cert-expiry-{}-{}-{}",
                                    slug(&group.id),
                                    slug(&user.username),
                                    slug(&cert.id)
                                ),
                                "Managed X.509 certificate expiry omitted",
                                format!(
                                    "Certificate {} for database user {} in project {} omitted notAfter.",
                                    cert.id, user.username, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/databaseUsers/{username}/certs",
                            );
                        }
                    }
                }
            }
        }

        if v1 {
            let has_unknown_tier = group
                .clusters
                .iter()
                .any(|cluster| !cluster.paused && cluster.is_unknown_tier());
            let has_eligible_cluster = group.clusters.iter().any(|cluster| {
                !cluster.paused
                    && cluster.is_dedicated()
                    && (cluster.is_infinite()
                        || cluster
                            .mongo_db_version
                            .as_deref()
                            .and_then(parse_mongo_version)
                            .is_some_and(|version| version >= (7, 0, 11)))
            });

            if !has_eligible_cluster {
                if has_unknown_tier {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("unknown-tier-{}", slug(&group.id)),
                        "Cluster tier unknown",
                        format!(
                            "Project {} ({}) contains a cluster with an unrecognized or omitted instance tier.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                } else if group.clusters_error.is_none() {
                    ineligible_projects = ineligible_projects.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::OutOfLicence);
                    facts.push_gap(
                        format!("tier-ineligible-{}", slug(&group.id)),
                        "Cluster tier does not support OIDC/LDAP database auth",
                        format!(
                            "Project {} ({}) has no non-paused M10+ dedicated cluster running MongoDB 7.0.11+; passwordless enforcement is out of licence on Free/Flex or older versions.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                }
                continue;
            }
            evaluated_projects = evaluated_projects.saturating_add(1);
        }

        for user in &group.database_users {
            let pair_key = format!("{}:{}", group.id, user.username);
            if approved_scram.contains(pair_key.as_str())
                || approved_scram.contains(user.username.as_str())
            {
                continue;
            }
            if is_static_scram_user(user) {
                violations = violations.saturating_add(1);
                let detail = if v1 {
                    format!(
                        "Database user {} in eligible project {} ({}) uses static SCRAM password auth (databaseName=admin).",
                        user.username, group.name, group.id
                    )
                } else {
                    format!(
                        "Database user {} in project {} ({}) uses static SCRAM password auth (databaseName=admin); migrate to passwordless $external auth (X.509 or AWS IAM on any tier, or OIDC on M10+ MongoDB 7.0.11+).",
                        user.username, group.name, group.id
                    )
                };
                facts.push_failure(
                    database_user(&group.id, user),
                    format!("scram-user-{}-{}", slug(&group.id), slug(&user.username)),
                    "Unapproved static SCRAM database user",
                    detail,
                    "GET /api/atlas/v2/groups/{groupId}/databaseUsers",
                );
            }
        }
    }

    let summary_detail = if v1 {
        format!(
            "Checked {evaluated_projects} eligible M10+ (7.0.11+) project(s) and {ineligible_projects} ineligible Free/Flex/older project(s): {violations} violation(s), {undecided} undecided."
        )
    } else {
        format!(
            "Checked {evaluated_projects} project(s) across all cluster tiers: {violations} violation(s), {undecided} undecided."
        )
    };
    facts.push_pinned(
        "summary",
        "Database user authentication method summary",
        summary_detail,
        catalog::SOURCE,
    );

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if undecided > 0
        || evaluated_projects == 0
        || coverage.state() != CoverageState::Complete
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed if v1 => format!(
            "All database users across {evaluated_projects} eligible project(s) avoid unapproved static SCRAM passwords and managed X.509 certificates are valid."
        ),
        Outcome::Passed => format!(
            "All database users across {evaluated_projects} project(s) avoid unapproved static SCRAM passwords and managed X.509 certificates are valid."
        ),
        Outcome::Failed => format!(
            "Database user authentication check found {violations} violation(s) (static SCRAM or expiring X.509 certificates)."
        ),
        _ if v1 => "Database user authentication could not be fully judged (Free/Flex/pre-7.0.11 tier gate, unset cert threshold, missing cert expiry, or unreadable data).".to_owned(),
        _ => "Database user authentication could not be fully judged (no readable projects, unset cert threshold, missing cert expiry, or unreadable data).".to_owned(),
    };
    let blocking_settings: &[&str] = if missing_cert_days {
        &["Minimum certificate days remaining"]
    } else {
        &[]
    };
    ctx.finish_with_blocking_settings(
        rule,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
        blocking_settings,
    )
}

fn is_static_scram_user(user: &super::DatabaseUser) -> bool {
    let is_none = |value: &str| {
        let trimmed = value.trim();
        trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NONE")
    };
    user.database_name.eq_ignore_ascii_case("admin")
        && is_none(&user.x509_type)
        && is_none(&user.aws_iam_type)
        && is_none(&user.ldap_auth_type)
        && is_none(&user.oidc_auth_type)
}

/// Rule 10: `mongodb-atlas-org-session-timeouts-and-support-access`.
pub(super) fn eval_org_session_timeouts_and_support_access(
    ctx: &EvalCtx<'_>,
    v1: bool,
) -> CheckResult {
    let rule = if v1 {
        catalog::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS_V1
    } else {
        catalog::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS
    };
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];

    if let Some(error) = ctx.inputs.org_settings_error {
        coverage = coverage.and(false, coverage_reason(error));
        facts.push_gap(
            "gap-org-settings",
            "Organization settings unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            ),
            catalog::SOURCE,
        );
        return ctx.finish(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Session timeout and support access controls could not be read.".to_owned(),
        );
    }

    let Some(settings) = &ctx.inputs.org_settings else {
        coverage = coverage.and(false, CoverageReason::SourceUnavailable);
        facts.push_gap(
            "gap-org-settings",
            "Organization settings missing",
            "Organization settings were not collected.",
            catalog::SOURCE,
        );
        return ctx.finish(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Organization settings were missing.".to_owned(),
        );
    };

    if let Some(gen_ai) = settings.gen_ai_features_enabled {
        facts.push(
            "org-genai-features",
            "Organization GenAI features flag",
            format!("OrganizationSettings.genAIFeaturesEnabled = {gen_ai} (informational)."),
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        );
    }

    let (Some(max_idle), Some(max_abs)) = (
        ctx.params.max_idle_session_timeout_seconds,
        ctx.params.max_absolute_session_timeout_seconds,
    ) else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = Vec::new();
        if ctx.params.max_idle_session_timeout_seconds.is_none() {
            blocking_settings.push("Maximum idle session timeout");
        }
        if ctx.params.max_absolute_session_timeout_seconds.is_none() {
            blocking_settings.push("Maximum absolute session timeout");
        }
        facts.push_gap(
            "missing-session-timeout-params",
            "Session timeout thresholds unset",
            "Set both maxIdleSessionTimeoutSeconds and maxAbsoluteSessionTimeoutSeconds to evaluate session timeouts.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Session timeout check waits for maxIdleSessionTimeoutSeconds and maxAbsoluteSessionTimeoutSeconds.".to_owned(),
            &blocking_settings,
        );
    };

    let mut violations = 0usize;
    // Atlas OpenAPI v2 `CustomSessionTimeouts`:
    // <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>
    // `idleSessionTimeoutInSeconds` null means no idle timeout on Atlas Commercial;
    // `absoluteSessionTimeoutInSeconds` null applies the documented default of 43,200s (12h).
    let idle = settings
        .custom_session_timeouts
        .as_ref()
        .and_then(|timeouts| timeouts.idle_session_timeout_in_seconds);
    match idle {
        Some(seconds) if seconds <= max_idle => facts.push_pinned(
            "idle-timeout",
            "Idle session timeout",
            format!("idleSessionTimeoutInSeconds = {seconds}s (limit {max_idle}s)."),
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        ),
        Some(seconds) => {
            violations = violations.saturating_add(1);
            facts.push_failure(
                None,
                "idle-timeout",
                "Idle session timeout exceeds limit",
                format!("idleSessionTimeoutInSeconds = {seconds}s, exceeding {max_idle}s."),
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            );
        }
        None => {
            violations = violations.saturating_add(1);
            facts.push_failure(
                None,
                "idle-timeout",
                "Idle session timeout unset",
                "idleSessionTimeoutInSeconds is null (no idle timeout enforced on Atlas Commercial).",
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            );
        }
    }

    let abs = settings
        .custom_session_timeouts
        .as_ref()
        .and_then(|timeouts| timeouts.absolute_session_timeout_in_seconds)
        .unwrap_or(catalog::DEFAULT_ABSOLUTE_SESSION_TIMEOUT_SECONDS);
    if abs > max_abs {
        violations = violations.saturating_add(1);
        facts.push_failure(
            None,
            "absolute-timeout",
            "Absolute session timeout exceeds limit",
            format!("Effective absoluteSessionTimeoutInSeconds = {abs}s, exceeding {max_abs}s."),
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        );
    } else {
        facts.push_pinned(
            "absolute-timeout",
            "Absolute session timeout",
            format!("Effective absoluteSessionTimeoutInSeconds = {abs}s (limit {max_abs}s)."),
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        );
    }

    if ctx.params.require_restrict_employee_access == Some(true) {
        match settings.restrict_employee_access {
            Some(true) => facts.push_pinned(
                "restrict-employee-access",
                "MongoDB Support access restricted",
                "OrganizationSettings.restrictEmployeeAccess is true.",
                "GET /api/atlas/v2/orgs/{orgId}/settings",
            ),
            Some(false) => {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    None,
                    "restrict-employee-access",
                    "MongoDB Support access not restricted",
                    "OrganizationSettings.restrictEmployeeAccess is false while requireRestrictEmployeeAccess is true.",
                    "GET /api/atlas/v2/orgs/{orgId}/settings",
                );
            }
            None => {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    "restrict-employee-access",
                    "MongoDB Support access restriction omitted",
                    "OrganizationSettings omitted restrictEmployeeAccess while requireRestrictEmployeeAccess is true.",
                    "GET /api/atlas/v2/orgs/{orgId}/settings",
                );
            }
        }
    } else {
        facts.push(
            "restrict-employee-access",
            "MongoDB Support access restriction",
            format!(
                "restrictEmployeeAccess = {:?}.",
                settings.restrict_employee_access
            ),
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        );
    }

    let has_contact = settings
        .security_contact
        .as_deref()
        .is_some_and(|contact| !contact.trim().is_empty());
    if !has_contact {
        violations = violations.saturating_add(1);
        facts.push_failure(
            None,
            "security-contact",
            "Security contact missing",
            "OrganizationSettings.securityContact is empty.",
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        );
    } else {
        facts.push_pinned(
            "security-contact",
            "Security contact configured",
            format!(
                "OrganizationSettings.securityContact is set to {}.",
                settings
                    .security_contact
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
            ),
            "GET /api/atlas/v2/orgs/{orgId}/settings",
        );
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed if v1 => {
            "Organization session timeouts, support access controls, and security contact meet policy."
                .to_owned()
        }
        Outcome::Passed => {
            "Organization Atlas UI session timeouts (Public Preview), support access controls, and security contact meet policy."
                .to_owned()
        }
        Outcome::Failed => format!(
            "Organization session timeout and support access check found {violations} violation(s)."
        ),
        _ => "Organization session timeout and support access controls could not be fully verified."
            .to_owned(),
    };
    ctx.finish(rule, scope, None, coverage, outcome, facts, description)
}

/// Rule 11: `mongodb-atlas-control-plane-events-no-unremediated-weakening`.
pub(super) fn eval_control_plane_events(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];

    let Some(lookback_days) = ctx.params.lookback_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push_gap(
            "missing-lookback-days",
            "Lookback window unset",
            "Set lookbackDays to scan Organization Activity Feed events for unremediated security downgrades.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Control-plane Activity Feed check waits for lookbackDays to be configured.".to_owned(),
            &["Activity Feed lookback window"],
        );
    };

    let window_from = ctx
        .inputs
        .observed_at
        .checked_sub_days(Days::new(u64::from(lookback_days)))
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
    let observed_any = (ctx.inputs.org_security_events_error.is_none()
        || !ctx.inputs.org_security_events.is_empty())
        || ctx
            .inputs
            .groups
            .iter()
            .any(|group| !group.events.is_empty());

    if let Some(error) = ctx.inputs.org_security_events_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-org-events",
            "Organization events unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/events",
            ),
            catalog::SOURCE,
        );
    }
    // Replay legacy project event errors only when present in a recorded receipt.
    for group in &ctx.inputs.groups {
        if let Some(error) = group.events_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-group-events-{}", slug(&group.id)),
                "Project events unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/events", group.id),
                ),
                catalog::SOURCE,
            );
        }
    }

    let all_events: Vec<&ActivityEvent> = ctx
        .inputs
        .org_security_events
        .iter()
        .chain(
            ctx.inputs
                .groups
                .iter()
                .flat_map(|group| group.events.iter()),
        )
        .filter(|event| event.created >= window_from && event.created <= ctx.inputs.observed_at)
        .collect();

    let mut violations = 0usize;
    for (weakening, restoration) in TRACKED_WEAKENING_PAIRS {
        let latest_weak = all_events
            .iter()
            .copied()
            .filter(|event| event.event_type_name.eq_ignore_ascii_case(weakening))
            .max_by_key(|event| event.created);
        let latest_restore = all_events
            .iter()
            .copied()
            .filter(|event| event.event_type_name.eq_ignore_ascii_case(restoration))
            .max_by_key(|event| event.created);

        if let Some(weak) = latest_weak {
            let remediated = latest_restore.is_some_and(|restore| restore.created > weak.created);
            if !remediated {
                violations = violations.saturating_add(1);
                facts.push_failure_at(
                    resource("event", &[&weak.id], &weak.id),
                    format!("unremediated-{}", slug(weakening)),
                    "Unremediated control-plane security downgrade",
                    format!(
                        "Event {weakening} (id {}, actor {}) at {} has no newer {restoration} event within the {lookback_days}-day window.",
                        weak.id,
                        weak.username.as_deref().unwrap_or("unknown"),
                        weak.created
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/events",
                    weak.created,
                );
            } else if let Some(restore) = latest_restore {
                facts.push_at(
                    format!("remediated-{}", slug(weakening)),
                    "Remediated control-plane change",
                    format!(
                        "Event {weakening} at {} was superseded by {restoration} at {}.",
                        weak.created, restore.created
                    ),
                    "GET /api/atlas/v2/orgs/{orgId}/events",
                    restore.created,
                );
            }
        }
    }

    facts.push_pinned(
        "summary",
        "Control-plane Activity Feed summary",
        format!(
            "Scanned {} event(s) over {lookback_days} day(s): {violations} unremediated security downgrade(s).",
            all_events.len()
        ),
        catalog::SOURCE,
    );

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "No unremediated control-plane security downgrades found over the last {lookback_days} day(s)."
        ),
        Outcome::Failed => format!(
            "Found {violations} unremediated control-plane security downgrade(s) in the last {lookback_days} day(s)."
        ),
        _ => "Control-plane Activity Feed events could not be read in full.".to_owned(),
    };
    ctx.finish(
        catalog::CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING,
        scope,
        Some(window_from),
        coverage,
        outcome,
        facts,
        description,
    )
}

pub(super) fn project_scope(ctx: &EvalCtx<'_>) -> Vec<String> {
    let mut scope = vec![ctx.inputs.target().id];
    for group in &ctx.inputs.groups {
        if !group.id.trim().is_empty() {
            scope.push(group.id.clone());
        }
    }
    scope
}
