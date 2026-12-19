//! Access, identity, governance, and Enterprise Audit Trail rules (Rules 1-15).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Datelike, Days, TimeDelta};

use super::{
    ADMIN_COUNT_BOUNDED, ADMINS_MFA_OR_SSO, ALL_MEMBERS_MFA_OR_SSO, APP_COLLABORATORS_AUTHORIZED,
    CONNECTOR_NO_STALE_SSH_KEYS, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
    ENTERPRISE_AUDIT_ARCHIVES_RETAINED, ENTERPRISE_AUDIT_TRAIL_ACTIVE,
    ENTERPRISE_EMAIL_DOMAINS_RESTRICTED, EvalContext, Failures, LEAVERS_REMOVED,
    MEMBERS_SSO_FEDERATED, SOURCE, SSO_CONFIGURED, STALE_TEAM_INVITATIONS, TEAM_APPS_LOCKED,
    TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE, coverage_reason, email_domain, valid_archive_months,
    valid_day_span,
};
use crate::connector_contract::leavers::leaver_key;
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, CoverageState, Outcome, Provider, RuleIdentity,
    },
    heroku_connector::client::SourceError,
    hr_roster::{MatchKey, Status},
};

fn is_privileged_team_role(role_opt: Option<&str>) -> bool {
    role_opt.is_some_and(|val| {
        let lower = val.trim().to_ascii_lowercase();
        lower == "admin" || lower == "owner"
    })
}

fn is_privileged_enterprise_perms(perms: &[String]) -> bool {
    perms.iter().any(|perm| {
        let lower = perm.trim().to_ascii_lowercase();
        lower == "manage" || lower == "create"
    })
}

fn has_enterprise_manage(perms: &[String]) -> bool {
    perms
        .iter()
        .any(|perm| perm.trim().eq_ignore_ascii_case("manage"))
}

/// Shared evaluator for Rules 1 (`admins_only = true`) and 2 (`admins_only = false`).
fn eval_member_mfa_or_sso(
    ctx: &EvalContext<'_>,
    rule: RuleIdentity,
    admins_only: bool,
) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "teams".to_owned(),
        "enterprise-accounts".to_owned(),
        "members".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();
    let mut observed_any = false;

    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "OAuth scope read and Team viewer role",
            err,
        ));
    }
    if let Some(err) = inputs.enterprise_accounts_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "OAuth scope read and Enterprise Account view permission",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    if inputs.teams.is_empty() && inputs.enterprise_accounts.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-personal-only",
                "Plan limitation",
                "No Heroku Team or Enterprise Account is visible; personal accounts do not expose team member MFA or SSO status via Platform API v3.",
                SOURCE,
            ));
        }
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Team or Enterprise Account was readable to evaluate member MFA/SSO.",
        );
    }

    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut missing_mfa_field = 0u32;

    for team in &inputs.teams {
        if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
            let has_partial = inputs
                .team_members
                .get(&team.id)
                .is_some_and(|list| !list.is_empty());
            coverage = coverage.and(has_partial || observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-members-{}", team.id),
                &format!("GET /teams/{}/members", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
        }
        let Some(members) = inputs.team_members.get(&team.id) else {
            if !inputs.team_members_errors.contains_key(&team.id) {
                coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
            }
            continue;
        };
        for member in members {
            if admins_only && !is_privileged_team_role(member.member_role.as_deref()) {
                continue;
            }
            observed_any = true;
            let is_sso = member.federated == Some(true) || member.identity_provider.is_some();
            if is_sso || member.two_factor_authentication == Some(true) {
                compliant = compliant.saturating_add(1);
            } else if member.two_factor_authentication == Some(false) {
                failures.add("team-member", &member.id, &member.id);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-team-{}-{}", team.id, member.id),
                    "Member without MFA or SSO",
                    format!(
                        "{} (role {}) on team {} is not federated via SSO and reports two_factor_authentication: false.",
                        member.email,
                        member.member_role.as_deref().unwrap_or("unknown"),
                        team.name,
                    ),
                    format!("{SOURCE}, team {} member {}", team.name, member.id),
                ));
            } else {
                missing_mfa_field = missing_mfa_field.saturating_add(1);
                facts.push(ctx.obs(
                    format!("mfa-absent-team-{}-{}", team.id, member.id),
                    "MFA status unavailable on plan",
                    format!(
                        "{} on team {} is non-federated and Heroku omitted two_factor_authentication (non-Enterprise Teams may omit MFA state via API; verify via Dashboard Access tab).",
                        member.email, team.name
                    ),
                    format!("{SOURCE}, team {} member {}", team.name, member.id),
                ));
            }
        }
    }

    for ent in &inputs.enterprise_accounts {
        if let Some(err) = inputs.enterprise_members_errors.get(&ent.id).copied() {
            let has_partial = inputs
                .enterprise_members
                .get(&ent.id)
                .is_some_and(|list| !list.is_empty());
            coverage = coverage.and(has_partial || observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-ent-members-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/members", ent.name),
                "Enterprise Account view permission with OAuth scope read",
                err,
            ));
        }
        let Some(members) = inputs.enterprise_members.get(&ent.id) else {
            if !inputs.enterprise_members_errors.contains_key(&ent.id) {
                coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
            }
            continue;
        };
        for member in members {
            if admins_only && !is_privileged_enterprise_perms(&member.permissions) {
                continue;
            }
            observed_any = true;
            let is_sso = member.identity_provider.is_some();
            if is_sso || member.two_factor_authentication == Some(true) {
                compliant = compliant.saturating_add(1);
            } else if member.two_factor_authentication == Some(false) {
                failures.add("enterprise-member", &member.id, &member.id);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-ent-{}-{}", ent.id, member.id),
                    "Enterprise member without MFA or SSO",
                    format!(
                        "{} (permissions: {}) on Enterprise Account {} is not federated via SSO and reports two_factor_authentication: false.",
                        member.email,
                        member.permissions.join(", "),
                        ent.name,
                    ),
                    format!(
                        "{SOURCE}, enterprise account {} member {}",
                        ent.name, member.id
                    ),
                ));
            } else {
                missing_mfa_field = missing_mfa_field.saturating_add(1);
                facts.push(ctx.obs(
                    format!("mfa-absent-ent-{}-{}", ent.id, member.id),
                    "MFA status unavailable",
                    format!(
                        "{} on Enterprise Account {} is non-federated and two_factor_authentication was omitted.",
                        member.email, ent.name
                    ),
                    format!(
                        "{SOURCE}, enterprise account {} member {}",
                        ent.name, member.id
                    ),
                ));
            }
        }
    }

    if missing_mfa_field > 0 {
        coverage = coverage.and(observed_any, CoverageReason::OutOfLicence);
    }

    let total = compliant
        .saturating_add(failed)
        .saturating_add(missing_mfa_field);
    let subject = if admins_only {
        "privileged Heroku admins/managers"
    } else {
        "Heroku members"
    };
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "MFA / SSO summary",
            format!(
                "Evaluated {total} {subject} across {} team(s) and {} enterprise account(s): {compliant} compliant (MFA or SSO), {failed} non-compliant, {missing_mfa_field} missing MFA state.",
                inputs.teams.len(),
                inputs.enterprise_accounts.len(),
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || missing_mfa_field > 0 || total == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= missing_mfa_field > 0;
    let result = ctx.finish(
        rule,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated MFA/SSO for {total} {subject} ({failed} non-compliant)."),
    );
    failures.attach(result)
}

/// Rule 1: `heroku-admins-mfa-or-sso`
pub(crate) fn eval_admins_mfa_or_sso(ctx: &EvalContext<'_>) -> CheckResult {
    eval_member_mfa_or_sso(ctx, ADMINS_MFA_OR_SSO, true)
}

/// Rule 2: `heroku-all-members-mfa-or-sso`
pub(crate) fn eval_all_members_mfa_or_sso(ctx: &EvalContext<'_>) -> CheckResult {
    eval_member_mfa_or_sso(ctx, ALL_MEMBERS_MFA_OR_SSO, false)
}

fn hr_roster_source_label(roster: &crate::hr_roster::Roster, provider: Option<Provider>) -> String {
    match provider {
        Some(provider) => roster.source_label(provider),
        None if !roster.sources.is_empty() => crate::hr_roster::format_provider_names(
            &roster
                .sources
                .iter()
                .map(|source| source.provider)
                .collect::<Vec<_>>(),
        ),
        None => "HR roster".to_owned(),
    }
}

fn hr_person_source_label(person: &crate::hr_roster::Person, provider: Option<Provider>) -> String {
    match provider {
        Some(provider) => person.source_label(provider),
        None if !person.sources.is_empty() => person.source_label(Provider::Rippling),
        None => "HR roster".to_owned(),
    }
}

/// Rule 3: `heroku-leavers-removed`
pub(crate) fn eval_leavers_removed(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "hr-roster".to_owned(),
        "teams".to_owned(),
        "enterprise-accounts".to_owned(),
        "apps".to_owned(),
        "invitations".to_owned(),
    ];
    let mut failures = Failures::default();
    let mut facts = Vec::new();
    let mut coverage = Coverage::complete();

    if !inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts);
        facts.push(ctx.obs(
            "evidence-gap-hr-roster",
            "Multiple HR sources",
            detail.clone(),
            "Open Compliance HR people roster",
        ));
        return ctx.finish(
            LEAVERS_REMOVED,
            scope,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Outcome::InsufficientEvidence,
            facts,
            detail,
        );
    }

    let Some(roster) = inputs.hr_roster.as_ref().filter(|roster| roster.complete) else {
        let detail = match &inputs.hr_roster {
            None => "No HR connector has recorded a people roster for this workspace yet. Connect an HR connector (such as Rippling), run it until its roster is complete, and run this check again.".to_owned(),
            Some(partial) => match inputs.hr_roster_provider {
                Some(provider) if !partial.sources.is_empty() => {
                    crate::hr_roster::incomplete_roster_detail(&crate::hr_roster::Recorded {
                        provider,
                        roster: partial.clone(),
                    })
                }
                _ => format!(
                    "The latest people roster from {} ({}) was not read in full, so no leaver can be judged.",
                    hr_roster_source_label(partial, inputs.hr_roster_provider),
                    partial.as_of.format("%-d %b %Y, %H:%M UTC"),
                ),
            },
        };
        facts.push(ctx.obs(
            "evidence-gap-hr-roster",
            "Missing complete HR roster",
            detail,
            "Open Compliance HR people roster",
        ));
        return ctx.finish(
            LEAVERS_REMOVED,
            scope,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Outcome::InsufficientEvidence,
            facts,
            "Cannot evaluate Heroku leaver removal without a complete workspace HR roster.",
        );
    };

    let Some(grace) = ctx.params.leaver_grace_days else {
        facts.push(ctx.obs(
            "missing-parameter-leaver-grace-days",
            "Leaver grace window not configured",
            "Configure leaverGraceDays before evaluating whether terminated personnel were removed from Heroku in time.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            LEAVERS_REMOVED,
            scope,
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "Cannot evaluate Heroku leaver removal because leaverGraceDays is not configured.",
            &["Leaver grace window"],
        );
    };
    let cutoff = if valid_day_span(ctx.finished_at, grace) {
        ctx.finished_at
            .date_naive()
            .checked_sub_days(Days::new(u64::from(grace)))
    } else {
        None
    };
    let Some(cutoff) = cutoff else {
        facts.push(ctx.obs(
            "invalid-parameter-leaver-grace-days",
            "Invalid leaverGraceDays parameter",
            format!(
                "leaverGraceDays ({grace}) exceeds representable calendar date bounds for this run."
            ),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            LEAVERS_REMOVED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Cannot evaluate Heroku leaver removal because leaverGraceDays is out of range.",
        );
    };

    // Collect Heroku access surfaces keyed by normalized lowercase email.
    let mut surfaces: BTreeMap<String, Vec<(&str, &str, String)>> = BTreeMap::new();
    let mut observed_any = false;

    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    if let Some(err) = inputs.enterprise_accounts_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account view permission with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    for team in &inputs.teams {
        if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-members-{}", team.id),
                &format!("GET /teams/{}/members", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
        } else if let Some(members) = inputs.team_members.get(&team.id) {
            for member in members {
                observed_any = true;
                let email = member.email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces.entry(email).or_default().push((
                        "team-member",
                        &member.id,
                        format!(
                            "Team {} member (role {})",
                            team.name,
                            member.member_role.as_deref().unwrap_or("unknown")
                        ),
                    ));
                }
            }
        } else {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
        }
        if let Some(err) = inputs.team_invitations_errors.get(&team.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-invitations-{}", team.id),
                &format!("GET /teams/{}/invitations", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
        } else if let Some(invitations) = inputs.team_invitations.get(&team.id) {
            for inv in invitations {
                observed_any = true;
                let email = inv.user_email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces.entry(email).or_default().push((
                        "invitation",
                        &inv.id,
                        format!("Pending invitation on team {}", team.name),
                    ));
                }
            }
        } else {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
        }
        if let Some(err) = inputs.team_apps_errors.get(&team.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-apps-{}", team.id),
                &format!("GET /teams/{}/apps", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
        } else if !inputs.team_apps.contains_key(&team.id) {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
        }
    }

    for ent in &inputs.enterprise_accounts {
        if let Some(err) = inputs.enterprise_members_errors.get(&ent.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-ent-members-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/members", ent.name),
                "Enterprise Account view permission with OAuth scope read",
                err,
            ));
        } else if let Some(members) = inputs.enterprise_members.get(&ent.id) {
            for member in members {
                observed_any = true;
                let email = member.email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces.entry(email).or_default().push((
                        "enterprise-member",
                        &member.id,
                        format!(
                            "Enterprise Account {} member ({})",
                            ent.name,
                            member.permissions.join(", ")
                        ),
                    ));
                }
            }
        } else {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
        }
    }

    let active_apps = ctx.active_apps();
    let mut app_names: BTreeMap<&str, &str> = inputs
        .apps
        .iter()
        .map(|app| (app.id.as_str(), app.name.as_str()))
        .collect();
    for app in &active_apps {
        app_names
            .entry(app.id.as_str())
            .or_insert(app.name.as_str());
    }
    let mut inspected_apps: BTreeSet<&str> = BTreeSet::new();
    for app in &active_apps {
        inspected_apps.insert(app.id.as_str());
        if let Some(err) = inputs.app_collaborators_errors.get(&app.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-app-collab-{}", app.id),
                &format!("GET /apps/{}/collaborators", app.name),
                "Team viewer role or App View permission with OAuth scope read",
                err,
            ));
        }
        if let Some(collabs) = inputs.app_collaborators.get(&app.id) {
            for collab in collabs {
                observed_any = true;
                let email = collab.user_email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces.entry(email).or_default().push((
                        "collaborator",
                        &collab.id,
                        format!("Collaborator on app {}", app.name),
                    ));
                }
            }
        } else if !inputs.app_collaborators_errors.contains_key(&app.id) {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
            facts.push(ctx.obs(
                format!("missing-app-collab-{}", app.id),
                "App collaborators unread",
                format!(
                    "Collaborators were not returned for active app {}.",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
        }
    }
    for (app_id, collabs) in &inputs.app_collaborators {
        if inspected_apps.contains(app_id.as_str()) {
            continue;
        }
        let app_name = app_names.get(app_id.as_str()).copied().unwrap_or(app_id);
        for collab in collabs {
            observed_any = true;
            let email = collab.user_email.trim().to_ascii_lowercase();
            if !email.is_empty() {
                surfaces.entry(email).or_default().push((
                    "collaborator",
                    &collab.id,
                    format!("Collaborator on app {app_name}"),
                ));
            }
        }
    }
    for (app_id, err) in &inputs.app_collaborators_errors {
        if inspected_apps.contains(app_id.as_str()) {
            continue;
        }
        coverage = coverage.and(observed_any, coverage_reason(*err));
        let app_name = app_names.get(app_id.as_str()).copied().unwrap_or(app_id);
        facts.push(ctx.error_obs(
            format!("gap-app-collab-{app_id}"),
            &format!("GET /apps/{app_name}/collaborators"),
            "Team viewer role or App View permission with OAuth scope read",
            *err,
        ));
    }

    // Count work_email occurrences across the HR roster to detect ambiguous matches.
    let mut email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &roster.people {
        if let Some(email) = person.key(MatchKey::WorkEmail) {
            *email_counts.entry(email).or_default() += 1;
        }
    }

    let is_multi_hr = !roster.sources.is_empty();
    let roster_source = hr_roster_source_label(roster, inputs.hr_roster_provider);
    let conflicts = roster.conflicts.len();
    let mut failed = 0u32;
    let mut passed = 0u32;
    let mut not_due = 0u32;
    let mut undecided = u32::try_from(conflicts).unwrap_or(u32::MAX);
    let mut passing_facts = Vec::new();

    for person in roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
    {
        let person_source = hr_person_source_label(person, inputs.hr_roster_provider);
        let Some(email) = person.key(MatchKey::WorkEmail) else {
            undecided = undecided.saturating_add(1);
            let (detail, source) = if is_multi_hr {
                (
                    format!(
                        "Terminated HR person {} ({person_source}) has no work email recorded, so Heroku access cannot be matched.",
                        person.id
                    ),
                    format!("{person_source} people roster"),
                )
            } else {
                (
                    format!(
                        "Terminated HR person {} has no work email recorded, so Heroku access cannot be matched.",
                        person.id
                    ),
                    "Open Compliance HR people roster".to_owned(),
                )
            };
            facts.push(ctx.obs(
                leaver_key(1, &person.id),
                "Leaver missing work email",
                detail,
                source,
            ));
            continue;
        };
        if email_counts.get(&email).copied().unwrap_or(0) > 1 {
            undecided = undecided.saturating_add(1);
            let (detail, source) = if is_multi_hr {
                (
                    format!(
                        "Multiple HR people share work email {email} on {roster_source}; cannot unambiguously attribute Heroku access."
                    ),
                    format!("{person_source} people roster"),
                )
            } else {
                (
                    format!(
                        "Multiple HR people share work email {email}; cannot unambiguously attribute Heroku access."
                    ),
                    "Open Compliance HR people roster".to_owned(),
                )
            };
            facts.push(ctx.obs(
                leaver_key(1, &person.id),
                "Ambiguous HR email",
                detail,
                source,
            ));
            continue;
        }
        let Some(found) = surfaces.get(&email) else {
            passed = passed.saturating_add(1);
            passing_facts.push(ctx.obs(
                leaver_key(3, &person.id),
                "Leaver removed",
                format!("{email} (from {person_source}) has no remaining Heroku access."),
                format!("{person_source} person {}", person.id),
            ));
            continue;
        };
        let found_list = found
            .iter()
            .map(|(_, _, detail)| detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        match person.end_date {
            None => {
                undecided = undecided.saturating_add(1);
                let (detail, source) = if is_multi_hr {
                    (
                        format!(
                            "{email} (from {person_source}) is marked terminated with no end date recorded and still appears on Heroku: {found_list}."
                        ),
                        format!("{SOURCE} and {person_source} person {}", person.id),
                    )
                } else {
                    (
                        format!(
                            "{email} is marked terminated with no end date recorded and still appears on Heroku: {found_list}."
                        ),
                        format!("{SOURCE} and HR roster"),
                    )
                };
                facts.push(ctx.obs(
                    leaver_key(1, &person.id),
                    "Leaver missing end date",
                    detail,
                    source,
                ));
            }
            Some(end) if end < cutoff => {
                for (kind, id, _) in found {
                    failures.add(kind, id, id);
                }
                failed = failed.saturating_add(1);
                let (detail, source) = if is_multi_hr {
                    (
                        format!(
                            "{email} (from {person_source}) left on {end} (past {grace}-day grace window) and still appears on Heroku: {found_list}."
                        ),
                        format!("{SOURCE} and {person_source} person {}", person.id),
                    )
                } else {
                    (
                        format!(
                            "{email} left on {end} (past {grace}-day grace window) and still appears on Heroku: {found_list}."
                        ),
                        format!("{SOURCE} and HR roster"),
                    )
                };
                facts.push(ctx.obs(
                    leaver_key(0, &person.id),
                    "Leaver retains Heroku access",
                    detail,
                    source,
                ));
            }
            Some(end) => {
                not_due = not_due.saturating_add(1);
                passing_facts.push(ctx.obs(
                    leaver_key(2, &person.id),
                    "Leaver within grace window",
                    format!(
                        "{email} (from {person_source}) left on {end} and is within the {grace}-day grace window."
                    ),
                    format!("{SOURCE} and {person_source} person {}", person.id),
                ));
            }
        }
    }

    facts.extend(crate::hr_roster::conflict_observations(
        &roster.conflicts,
        ctx.finished_at,
    ));
    facts.extend(passing_facts);

    let summary_detail = if conflicts == 0 {
        format!(
            "HR roster ({roster_source}): {passed} removed, {failed} active past grace, {not_due} within grace/not yet due, {undecided} undecided.",
        )
    } else {
        format!(
            "HR roster ({roster_source}): {passed} removed, {failed} active past grace, {not_due} within grace/not yet due, {undecided} undecided ({conflicts} conflicting HR record(s)).",
        )
    };
    let summary_source = if is_multi_hr {
        format!("{SOURCE} and {roster_source} people roster")
    } else {
        format!("{SOURCE} and HR roster")
    };
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Heroku leavers summary",
            summary_detail,
            summary_source,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 {
        Outcome::InsufficientEvidence
    } else if passed > 0 {
        Outcome::Passed
    } else {
        Outcome::NotApplicable
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        LEAVERS_REMOVED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated HR leaver removal across Heroku surfaces ({failed} still active)."),
    );
    failures.attach(result)
}

/// Rule 4: `heroku-admin-count-bounded`
pub(crate) fn eval_admin_count_bounded(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "teams".to_owned(),
        "enterprise-accounts".to_owned(),
        "members".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    if let Some(err) = inputs.enterprise_accounts_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account view permission with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    if inputs.teams.is_empty() && inputs.enterprise_accounts.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-personal-only",
                "Plan limitation",
                "No Heroku Team or Enterprise Account is accessible; personal accounts have no team admin or enterprise manager roles.",
                SOURCE,
            ));
        }
        return ctx.finish(
            ADMIN_COUNT_BOUNDED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Team or Enterprise Account available to bound administrator counts.",
        );
    }

    let mut failed = 0u32;
    let mut missing_params = Vec::new();
    let mut blocking_settings: Vec<&str> = Vec::new();
    let mut evaluated = 0u32;

    if !inputs.teams.is_empty() {
        let team_bounds = match (ctx.params.min_team_admins, ctx.params.max_team_admins) {
            (Some(min), Some(max)) if min <= max => Some((min, max)),
            (Some(_), Some(_)) => {
                missing_params.push("valid minTeamAdmins <= maxTeamAdmins");
                blocking_settings.push("Minimum team admins");
                blocking_settings.push("Maximum team admins");
                None
            }
            _ => {
                if ctx.params.min_team_admins.is_none() {
                    missing_params.push("minTeamAdmins");
                    blocking_settings.push("Minimum team admins");
                }
                if ctx.params.max_team_admins.is_none() {
                    missing_params.push("maxTeamAdmins");
                    blocking_settings.push("Maximum team admins");
                }
                None
            }
        };
        for team in &inputs.teams {
            if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
                coverage = coverage.and(evaluated > 0, coverage_reason(err));
                facts.push(ctx.error_obs(
                    format!("gap-team-members-{}", team.id),
                    &format!("GET /teams/{}/members", team.name),
                    "Team viewer role with OAuth scope read",
                    err,
                ));
                continue;
            }
            let Some(members) = inputs.team_members.get(&team.id) else {
                coverage = coverage.and(evaluated > 0, CoverageReason::SourceUnavailable);
                continue;
            };
            let admins: u32 = members
                .iter()
                .filter(|member| is_privileged_team_role(member.member_role.as_deref()))
                .count()
                .try_into()
                .unwrap_or(u32::MAX);
            evaluated = evaluated.saturating_add(1);
            if let Some((min, max)) = team_bounds {
                if admins < min || admins > max {
                    failures.add("team", &team.id, &team.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-team-admins-{}", team.id),
                        "Team admin count out of bounds",
                        format!(
                            "Team {} has {admins} admin/owner member(s); allowed range is {min}..={max}.",
                            team.name
                        ),
                        format!("{SOURCE}, team {}", team.name),
                    ));
                } else {
                    facts.push(ctx.obs(
                        format!("ok-team-admins-{}", team.id),
                        "Team admin count within bounds",
                        format!(
                            "Team {} has {admins} admin/owner member(s) (allowed {min}..={max}).",
                            team.name
                        ),
                        format!("{SOURCE}, team {}", team.name),
                    ));
                }
            }
        }
    }

    if !inputs.enterprise_accounts.is_empty() {
        let ent_bounds = match (
            ctx.params.min_enterprise_managers,
            ctx.params.max_enterprise_managers,
        ) {
            (Some(min), Some(max)) if min <= max => Some((min, max)),
            (Some(_), Some(_)) => {
                missing_params.push("valid minEnterpriseManagers <= maxEnterpriseManagers");
                blocking_settings.push("Minimum enterprise managers");
                blocking_settings.push("Maximum enterprise managers");
                None
            }
            _ => {
                if ctx.params.min_enterprise_managers.is_none() {
                    missing_params.push("minEnterpriseManagers");
                    blocking_settings.push("Minimum enterprise managers");
                }
                if ctx.params.max_enterprise_managers.is_none() {
                    missing_params.push("maxEnterpriseManagers");
                    blocking_settings.push("Maximum enterprise managers");
                }
                None
            }
        };
        for ent in &inputs.enterprise_accounts {
            if let Some(err) = inputs.enterprise_members_errors.get(&ent.id).copied() {
                coverage = coverage.and(evaluated > 0, coverage_reason(err));
                facts.push(ctx.error_obs(
                    format!("gap-ent-members-{}", ent.id),
                    &format!("GET /enterprise-accounts/{}/members", ent.name),
                    "Enterprise Account view permission with OAuth scope read",
                    err,
                ));
                continue;
            }
            let Some(members) = inputs.enterprise_members.get(&ent.id) else {
                coverage = coverage.and(evaluated > 0, CoverageReason::SourceUnavailable);
                continue;
            };
            let managers: u32 = members
                .iter()
                .filter(|member| has_enterprise_manage(&member.permissions))
                .count()
                .try_into()
                .unwrap_or(u32::MAX);
            evaluated = evaluated.saturating_add(1);
            if let Some((min, max)) = ent_bounds {
                if managers < min || managers > max {
                    failures.add("enterprise-account", &ent.id, &ent.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-ent-managers-{}", ent.id),
                        "Enterprise manager count out of bounds",
                        format!(
                            "Enterprise Account {} has {managers} manage-permission member(s); allowed range is {min}..={max}.",
                            ent.name
                        ),
                        format!("{SOURCE}, enterprise account {}", ent.name),
                    ));
                } else {
                    facts.push(ctx.obs(
                        format!("ok-ent-managers-{}", ent.id),
                        "Enterprise manager count within bounds",
                        format!(
                            "Enterprise Account {} has {managers} manage-permission member(s) (allowed {min}..={max}).",
                            ent.name
                        ),
                        format!("{SOURCE}, enterprise account {}", ent.name),
                    ));
                }
            }
        }
    }

    if !missing_params.is_empty() && failed == 0 {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    if !missing_params.is_empty() {
        facts.push(ctx.obs(
            "missing-parameters",
            "Parameters not configured",
            format!(
                "Configure required bounds before deciding admin counts: {}.",
                missing_params.join(", ")
            ),
            "Open Compliance Heroku parameters",
        ));
    }

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete
        || !missing_params.is_empty()
        || evaluated == 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= !missing_params.is_empty();
    let result = ctx.finish_with_blocking_settings(
        ADMIN_COUNT_BOUNDED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated admin bounds across {evaluated} team/enterprise scope(s) ({failed} out of bounds)."),
        &blocking_settings,
    );
    failures.attach(result)
}

/// Rule 5: `heroku-team-default-role-least-privilege`
pub(crate) fn eval_team_default_role_least_privilege(ctx: &EvalContext<'_>) -> CheckResult {
    eval_team_default_role_least_privilege_for(ctx, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE)
}

pub(crate) fn eval_team_default_role_least_privilege_for(
    ctx: &EvalContext<'_>,
    rule: RuleIdentity,
) -> CheckResult {
    let is_v1 = rule.version.ends_with("@1");
    let inputs = ctx.inputs;
    let scope = vec!["teams".to_owned(), "team-preferences".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.teams_error {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    if inputs.teams.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-personal-only",
                "Plan limitation",
                "No Heroku Teams exist on this account; team default-permission applies only to Heroku Teams.",
                SOURCE,
            ));
        }
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Teams available to evaluate default-permission preferences.",
        );
    }

    let mut failed = 0u32;
    let mut evaluated = 0u32;
    let allowed = ctx.params.allowed_default_roles.as_deref();

    for team in &inputs.teams {
        if let Some(err) = inputs.team_preferences_errors.get(&team.id).copied() {
            coverage = coverage.and(evaluated > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-prefs-{}", team.id),
                &format!("GET /teams/{}/preferences", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(prefs) = inputs.team_preferences.get(&team.id) else {
            coverage = coverage.and(evaluated > 0, CoverageReason::SourceUnavailable);
            facts.push(ctx.obs(
                format!("missing-team-prefs-{}", team.id),
                "Team preferences unread",
                format!("Preferences were not returned for team {}.", team.name),
                format!("{SOURCE}, team {}", team.name),
            ));
            continue;
        };
        evaluated = evaluated.saturating_add(1);
        let default_role = prefs
            .default_permission
            .as_deref()
            .map(|val| val.trim().to_ascii_lowercase())
            .filter(|val| !val.is_empty());
        if is_v1 {
            let violates = match default_role.as_deref() {
                Some("admin") => true,
                Some(role_val) => {
                    allowed.is_some_and(|list| !list.iter().any(|item| item == role_val))
                }
                None => false,
            };
            if violates {
                failures.add("team", &team.id, &team.name);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-team-default-role-{}", team.id),
                    "Overprivileged default team role",
                    format!(
                        "Team {} sets default-permission to '{}'.",
                        team.name,
                        default_role.as_deref().unwrap_or("null")
                    ),
                    format!("{SOURCE}, team {} preferences", team.name),
                ));
            } else {
                facts.push(ctx.obs(
                    format!("ok-team-default-role-{}", team.id),
                    "Least-privilege default team role",
                    format!(
                        "Team {} sets default-permission to '{}'.",
                        team.name,
                        default_role.as_deref().unwrap_or("none")
                    ),
                    format!("{SOURCE}, team {} preferences", team.name),
                ));
            }
            continue;
        }
        let is_implicit = default_role.is_none();
        let effective_role = default_role.as_deref().unwrap_or("member");
        let violates = effective_role == "admin"
            || allowed.is_some_and(|list| !list.iter().any(|item| item == effective_role));
        if violates {
            failures.add("team", &team.id, &team.name);
            failed = failed.saturating_add(1);
            let detail = if is_implicit {
                format!(
                    "Team {} leaves default-permission unset (Heroku defaults to implicit 'member'), which is outside allowedDefaultRoles.",
                    team.name
                )
            } else {
                format!(
                    "Team {} sets default-permission to '{}'.",
                    team.name, effective_role
                )
            };
            facts.push(ctx.obs(
                format!("fail-team-default-role-{}", team.id),
                "Overprivileged default team role",
                detail,
                format!("{SOURCE}, team {} preferences", team.name),
            ));
        } else {
            let detail = if is_implicit {
                format!(
                    "Team {} default-permission is unset (Heroku defaults to 'member').",
                    team.name
                )
            } else {
                format!(
                    "Team {} sets default-permission to '{}'.",
                    team.name, effective_role
                )
            };
            facts.push(ctx.obs(
                format!("ok-team-default-role-{}", team.id),
                "Least-privilege default team role",
                detail,
                format!("{SOURCE}, team {} preferences", team.name),
            ));
        }
    }

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || evaluated == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let result = ctx.finish(
        rule,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated default team role across {evaluated} Heroku Team(s) ({failed} failed)."),
    );
    failures.attach(result)
}

/// Rule 6: `heroku-app-collaborators-authorized`
pub(crate) fn eval_app_collaborators_authorized(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "collaborators".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }
    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());
    for team in &inputs.teams {
        if let Some(err) = inputs.team_apps_errors.get(&team.id).copied() {
            coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-apps-{}", team.id),
                &format!("GET /teams/{}/apps", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
        }
    }

    let approved_emails = ctx.params.approved_collaborator_emails.as_deref();
    let allowed_domains = ctx.params.allowed_collaborator_domains.as_deref();
    if approved_emails.is_none() && allowed_domains.is_none() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameters",
            "Approval policy not configured",
            "Configure approvedCollaboratorEmails (use an empty list to forbid all external collaborators) and/or allowedCollaboratorDomains.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            APP_COLLABORATORS_AUTHORIZED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Cannot evaluate external app collaborators until approvedCollaboratorEmails or allowedCollaboratorDomains is configured.",
            &["Approved collaborator emails", "Allowed collaborator domains"],
        );
    }

    // Index team member emails per team ID/name only when the team's member roster was collected
    // cleanly; absent or errored rosters leave the team out of `team_member_emails` so apps owned
    // by that team never falsely flag internal members as external collaborators.
    let mut team_member_emails: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut team_members_gap_ids: BTreeSet<String> = BTreeSet::new();
    let mut team_members_gap_names: BTreeSet<String> = BTreeSet::new();
    for team in &inputs.teams {
        if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
            coverage = coverage.and(!team_member_emails.is_empty(), coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-members-{}", team.id),
                &format!("GET /teams/{}/members", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            team_members_gap_ids.insert(team.id.clone());
            team_members_gap_names.insert(team.name.to_ascii_lowercase());
            continue;
        }
        let Some(members) = inputs.team_members.get(&team.id) else {
            coverage = coverage.and(
                !team_member_emails.is_empty(),
                CoverageReason::SourceUnavailable,
            );
            facts.push(ctx.obs(
                format!("missing-team-members-{}", team.id),
                "Team member roster unread",
                format!("Members were not returned for team {}.", team.name),
                format!("{SOURCE}, team {}", team.name),
            ));
            team_members_gap_ids.insert(team.id.clone());
            team_members_gap_names.insert(team.name.to_ascii_lowercase());
            continue;
        };
        let emails: BTreeSet<String> = members
            .iter()
            .map(|member| member.email.trim().to_ascii_lowercase())
            .filter(|email| !email.is_empty())
            .collect();
        team_member_emails.insert(team.id.clone(), emails.clone());
        team_member_emails.insert(team.name.to_ascii_lowercase(), emails);
    }

    let active_apps = ctx.active_apps();
    if active_apps.is_empty() {
        if coverage.state() == CoverageState::Complete {
            facts.push(ctx.obs(
                "no-apps",
                "No active apps",
                "No active Heroku apps were listed to inspect collaborators.",
                SOURCE,
            ));
        }
        return ctx.finish(
            APP_COLLABORATORS_AUTHORIZED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No active Heroku apps found to evaluate external collaborators.",
        );
    }

    let self_email = inputs
        .account
        .as_ref()
        .map(|account| account.email.trim().to_ascii_lowercase())
        .filter(|email| !email.is_empty());
    let mut external_total = 0u32;
    let mut unapproved = 0u32;
    let mut undecided = 0u32;
    let mut evaluated_apps = 0u32;
    let mut observed_any = !team_member_emails.is_empty();
    let mut account_gap_recorded = false;

    for app in &active_apps {
        if let Some(err) = inputs.app_collaborators_errors.get(&app.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-collab-{}", app.id),
                &format!("GET /apps/{}/collaborators", app.name),
                "Team viewer role or App View permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(collabs) = inputs.app_collaborators.get(&app.id) else {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
            facts.push(ctx.obs(
                format!("missing-collab-{}", app.id),
                "App collaborators unread",
                format!(
                    "Collaborators were not returned for active app {}.",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
            continue;
        };
        evaluated_apps = evaluated_apps.saturating_add(1);
        let is_team_app = app.team_id.is_some() || app.team_name.is_some();
        let roster = if is_team_app {
            app.team_id
                .as_ref()
                .and_then(|tid| team_member_emails.get(tid))
                .or_else(|| {
                    app.team_name
                        .as_ref()
                        .and_then(|name| team_member_emails.get(&name.to_ascii_lowercase()))
                })
        } else {
            None
        };

        if is_team_app && roster.is_none() {
            let has_team_id_gap = app.team_id.as_ref().is_some_and(|tid| {
                inputs.team_members_errors.contains_key(tid) || team_members_gap_ids.contains(tid)
            });
            let has_team_name_gap = app
                .team_name
                .as_ref()
                .is_some_and(|name| team_members_gap_names.contains(&name.to_ascii_lowercase()));
            if !has_team_id_gap && !has_team_name_gap && inputs.teams_error.is_none() {
                coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
                facts.push(ctx.obs(
                    format!("missing-team-roster-{}", app.id),
                    "Owning team roster unavailable",
                    format!(
                        "Team app {} belongs to a team whose member roster was not collected, so non-collaborator-role entries cannot be classified as internal or external.",
                        app.name
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            }
        }

        if !is_team_app && self_email.is_none() && !collabs.is_empty() && !account_gap_recorded {
            account_gap_recorded = true;
            if let Some(err) = inputs.account_error {
                coverage = coverage.and(observed_any, coverage_reason(err));
                facts.push(ctx.error_obs(
                    "gap-account",
                    "GET /account",
                    "OAuth scope identity",
                    err,
                ));
            } else {
                coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
                facts.push(ctx.obs(
                    format!("missing-account-{}", app.id),
                    "Calling account identity unavailable",
                    format!(
                        "Personal app {} has {} collaborator(s), but GET /account identity is unavailable so the account owner cannot be distinguished from external collaborators.",
                        app.name,
                        collabs.len()
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            }
        }

        if collabs.is_empty()
            && ((is_team_app && roster.is_some()) || (!is_team_app && self_email.is_some()))
        {
            observed_any = true;
        }

        for collab in collabs {
            let email = collab.user_email.trim().to_ascii_lowercase();
            // Per Heroku Platform API v3 (`definitions.team-app-collaborator`,
            // `definitions.team.definitions.role`), non-team external collaborators carry
            // `role: "collaborator"`, whereas team members carry `"admin"`, `"member"`, `"owner"`,
            // or `null`.
            let explicit_external = collab
                .collaborator_role
                .as_deref()
                .is_some_and(|val| val.trim().eq_ignore_ascii_case("collaborator"));
            let is_external = if is_team_app {
                if let Some(members) = roster {
                    observed_any = true;
                    explicit_external || !members.contains(&email)
                } else if explicit_external {
                    observed_any = true;
                    true
                } else {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("undecided-collab-{}-{}", app.id, collab.id),
                        "Collaborator membership unverified",
                        format!(
                            "{email} (role {}) on team app {} could not be verified against the owning team's member roster.",
                            collab.collaborator_role.as_deref().unwrap_or("null"),
                            app.name
                        ),
                        format!("{SOURCE}, app {} collaborator {}", app.name, collab.id),
                    ));
                    continue;
                }
            } else if let Some(owner) = self_email.as_deref() {
                observed_any = true;
                email != owner
            } else {
                undecided = undecided.saturating_add(1);
                facts.push(ctx.obs(
                    format!("undecided-collab-{}-{}", app.id, collab.id),
                    "Personal app collaborator unverified",
                    format!(
                        "{email} on personal app {} could not be compared against the account owner because GET /account identity is unavailable.",
                        app.name
                    ),
                    format!("{SOURCE}, app {} collaborator {}", app.name, collab.id),
                ));
                continue;
            };
            if !is_external {
                continue;
            }
            external_total = external_total.saturating_add(1);
            let email_ok =
                approved_emails.is_some_and(|list| list.iter().any(|entry| entry == &email));
            let domain_ok = allowed_domains.is_some_and(|domains| {
                email_domain(&email).is_some_and(|dom| domains.iter().any(|entry| entry == &dom))
            });
            if !email_ok && !domain_ok {
                failures.add("collaborator", &collab.id, &collab.id);
                unapproved = unapproved.saturating_add(1);
                let has_manage = collab
                    .permissions
                    .iter()
                    .any(|perm| perm.eq_ignore_ascii_case("manage"));
                facts.push(ctx.obs(
                    format!("fail-collab-{}-{}", app.id, collab.id),
                    if has_manage {
                        "Unapproved external collaborator with manage permission"
                    } else {
                        "Unapproved external collaborator"
                    },
                    format!(
                        "{email} holds external collaborator access on app {} (permissions: {}).",
                        app.name,
                        if collab.permissions.is_empty() {
                            "none".to_owned()
                        } else {
                            collab.permissions.join(", ")
                        }
                    ),
                    format!("{SOURCE}, app {} collaborator {}", app.name, collab.id),
                ));
            }
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "External collaborators summary",
            format!(
                "Inspected {evaluated_apps} active app(s): {external_total} external collaborator(s) found, {unapproved} unapproved, {undecided} undecided."
            ),
            SOURCE,
        ),
    );

    let outcome = if unapproved > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || evaluated_apps == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        APP_COLLABORATORS_AUTHORIZED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {external_total} external collaborator(s) across {evaluated_apps} app(s) ({unapproved} unapproved)."),
    );
    failures.attach(result)
}

/// Rule 7: `heroku-sso-configured`
pub(crate) fn eval_sso_configured(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "enterprise-accounts".to_owned(),
        "teams".to_owned(),
        "identity-providers".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    if let Some(err) = inputs.enterprise_accounts_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account view permission with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    if inputs.teams.is_empty() && inputs.enterprise_accounts.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-personal-only",
                "Plan limitation",
                "SAML 2.0 SSO is available only for Heroku Teams and Heroku Enterprise Accounts.",
                SOURCE,
            ));
        }
        return ctx.finish(
            SSO_CONFIGURED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Team or Enterprise Account exists to evaluate SAML SSO.",
        );
    }

    let enterprise_has_idp = inputs
        .enterprise_accounts
        .iter()
        .any(|ent| ent.identity_provider.is_some());
    let mut failed = 0u32;
    let mut cert_undecided = 0u32;
    let mut sso_present = 0u32;

    for ent in &inputs.enterprise_accounts {
        if let Some(idp) = &ent.identity_provider {
            sso_present = sso_present.saturating_add(1);
            facts.push(ctx.obs(
                format!("ent-idp-{}", ent.id),
                "Enterprise Account SSO configured",
                format!(
                    "Enterprise Account {} uses identity provider {} ({}).",
                    ent.name,
                    idp.name.as_deref().unwrap_or("unnamed"),
                    idp.id
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
        }
    }

    for team in &inputs.teams {
        let is_enterprise_team = team
            .team_type
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("enterprise"));
        let covered =
            team.identity_provider.is_some() || (is_enterprise_team && enterprise_has_idp);
        if !covered {
            failures.add("team", &team.id, &team.name);
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-team-no-sso-{}", team.id),
                "Team lacks SAML SSO",
                format!(
                    "Heroku Team {} has identity_provider: null and is not covered by an Enterprise Account IdP.",
                    team.name
                ),
                format!("{SOURCE}, team {}", team.name),
            ));
            continue;
        }
        sso_present = sso_present.saturating_add(1);

        if let Some(err) = inputs.team_identity_providers_errors.get(&team.id).copied() {
            coverage = coverage.and(true, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-idp-{}", team.id),
                &format!("GET /teams/{}/identity-providers", team.name),
                "Team member or admin role with OAuth scope read (Viewer cannot inspect SAML signing certificates)",
                err,
            ));
            continue;
        }
        if let Some(idps) = inputs.team_identity_providers.get(&team.id)
            && !idps.is_empty()
        {
            let mut has_valid_cert = false;
            let mut has_expired_cert = false;
            let mut has_not_yet_valid_cert = false;
            let mut has_parse_error = false;
            let mut has_missing_cert = false;
            for idp in idps {
                let meta_ok = idp
                    .sso_target_url
                    .as_deref()
                    .is_some_and(|val| !val.trim().is_empty())
                    && idp
                        .entity_id
                        .as_deref()
                        .is_some_and(|val| !val.trim().is_empty());
                if !meta_ok {
                    failures.add("identity-provider", &idp.id, &idp.id);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-idp-meta-{}-{}", team.id, idp.id),
                        "Incomplete SAML IdP metadata",
                        format!(
                            "Team {} identity provider {} is missing entity_id or sso_target_url.",
                            team.name, idp.id
                        ),
                        format!("{SOURCE}, team {} identity provider {}", team.name, idp.id),
                    ));
                }
                if idp.certificate_parse_error {
                    has_parse_error = true;
                } else {
                    match (idp.certificate_not_before, idp.certificate_not_after) {
                        (Some(not_before), Some(not_after)) => {
                            if not_after <= ctx.finished_at {
                                has_expired_cert = true;
                            } else if not_before > ctx.finished_at {
                                has_not_yet_valid_cert = true;
                            } else {
                                has_valid_cert = true;
                            }
                        }
                        (_, Some(not_after)) if not_after <= ctx.finished_at => {
                            has_expired_cert = true;
                        }
                        (Some(not_before), _) if not_before > ctx.finished_at => {
                            has_not_yet_valid_cert = true;
                        }
                        _ => {
                            has_missing_cert = true;
                        }
                    }
                }
            }
            failures.incomplete |= has_parse_error || has_missing_cert;
            if !has_valid_cert && (has_expired_cert || has_not_yet_valid_cert) {
                failures.add("team", &team.id, &team.name);
                failed = failed.saturating_add(1);
                let (key, label, detail) = if has_expired_cert && has_not_yet_valid_cert {
                    (
                        format!("fail-idp-cert-validity-{}", team.id),
                        "SAML signing certificate outside validity window",
                        format!(
                            "No SAML signing certificate returned for team {} is currently valid as of {} (certificates are expired or not yet valid).",
                            team.name,
                            ctx.finished_at.format("%-d %b %Y")
                        ),
                    )
                } else if has_expired_cert {
                    (
                        format!("fail-idp-cert-expired-{}", team.id),
                        "Expired SAML signing certificate",
                        format!(
                            "All SAML signing certificates returned for team {} are expired as of {}.",
                            team.name,
                            ctx.finished_at.format("%-d %b %Y")
                        ),
                    )
                } else {
                    (
                        format!("fail-idp-cert-not-yet-valid-{}", team.id),
                        "SAML signing certificate not yet valid",
                        format!(
                            "SAML signing certificates returned for team {} are not yet valid as of {}.",
                            team.name,
                            ctx.finished_at.format("%-d %b %Y")
                        ),
                    )
                };
                facts.push(ctx.obs(
                    key,
                    label,
                    detail,
                    format!("{SOURCE}, team {} identity providers", team.name),
                ));
            } else if !has_valid_cert && has_parse_error {
                cert_undecided = cert_undecided.saturating_add(1);
                facts.push(ctx.obs(
                    format!("undecided-idp-cert-{}", team.id),
                    "SAML certificate unreadable",
                    format!(
                        "Could not parse X.509 validity dates from the SAML certificate on team {}.",
                        team.name
                    ),
                    format!("{SOURCE}, team {} identity providers", team.name),
                ));
            } else if !has_valid_cert && has_missing_cert {
                cert_undecided = cert_undecided.saturating_add(1);
                coverage = coverage.and(sso_present > 0, CoverageReason::SourceUnavailable);
                facts.push(ctx.obs(
                    format!("undecided-idp-cert-missing-{}", team.id),
                    "SAML certificate validity missing",
                    format!(
                        "SAML identity provider on team {} did not include complete X.509 certificate validity dates.",
                        team.name
                    ),
                    format!("{SOURCE}, team {} identity providers", team.name),
                ));
            }
        }
    }

    if inputs.teams.is_empty() && !enterprise_has_idp {
        for ent in &inputs.enterprise_accounts {
            failures.add("enterprise-account", &ent.id, &ent.name);
        }
        failed = failed.saturating_add(1);
        facts.push(ctx.obs(
            "fail-ent-no-sso",
            "Enterprise Account lacks SAML SSO",
            "No Enterprise Account has a SAML Identity Provider configured.",
            SOURCE,
        ));
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "SAML SSO summary",
            format!(
                "Checked {} team(s) and {} enterprise account(s): {sso_present} with SSO configured, {failed} failure(s), {cert_undecided} certificate parse gap(s).",
                inputs.teams.len(),
                inputs.enterprise_accounts.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || cert_undecided > 0 || sso_present == 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= cert_undecided > 0;
    let result = ctx.finish(
        SSO_CONFIGURED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated SAML SSO configuration ({failed} failure(s))."),
    );
    failures.attach(result)
}

/// Rule 8: `heroku-members-sso-federated`
pub(crate) fn eval_members_sso_federated(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "teams".to_owned(),
        "enterprise-accounts".to_owned(),
        "members".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    if let Some(err) = inputs.enterprise_accounts_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account view permission with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    let enterprise_has_idp = inputs
        .enterprise_accounts
        .iter()
        .any(|ent| ent.identity_provider.is_some());
    let sso_teams: Vec<_> = inputs
        .teams
        .iter()
        .filter(|team| {
            team.identity_provider.is_some()
                || (enterprise_has_idp
                    && team
                        .team_type
                        .as_deref()
                        .is_some_and(|kind| kind.eq_ignore_ascii_case("enterprise")))
        })
        .collect();
    let sso_enterprises: Vec<_> = inputs
        .enterprise_accounts
        .iter()
        .filter(|ent| ent.identity_provider.is_some())
        .collect();

    if sso_teams.is_empty() && sso_enterprises.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "no-sso-enabled",
                "SSO not configured",
                "No Heroku Team or Enterprise Account has SAML SSO enabled; SSO federation cannot be evaluated until SSO is configured.",
                SOURCE,
            ));
        }
        return ctx.finish(
            MEMBERS_SSO_FEDERATED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No SSO-enabled Heroku Team or Enterprise Account found.",
        );
    }

    let exempt = ctx
        .params
        .approved_non_federated_accounts
        .as_deref()
        .unwrap_or(&[]);
    let is_exempt = |email: &str| {
        let lower = email.trim().to_ascii_lowercase();
        exempt.iter().any(|entry| entry == &lower)
    };

    let mut federated_count = 0u32;
    let mut exempt_count = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for team in &sso_teams {
        if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
            coverage = coverage.and(federated_count > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-members-{}", team.id),
                &format!("GET /teams/{}/members", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(members) = inputs.team_members.get(&team.id) else {
            coverage = coverage.and(
                federated_count > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        for member in members {
            if is_exempt(&member.email) {
                exempt_count = exempt_count.saturating_add(1);
                continue;
            }
            match member.federated {
                Some(true) if member.identity_provider.is_some() => {
                    federated_count = federated_count.saturating_add(1);
                }
                Some(false) | Some(true) => {
                    failures.add("team-member", &member.id, &member.id);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-non-sso-team-{}-{}", team.id, member.id),
                        "Non-federated member on SSO team",
                        format!(
                            "{} on SSO-enabled team {} is not federated (federated={:?}, identity_provider={}).",
                            member.email,
                            team.name,
                            member.federated,
                            member.identity_provider.is_some()
                        ),
                        format!("{SOURCE}, team {} member {}", team.name, member.id),
                    ));
                }
                None => {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(
                        federated_count > 0 || failed > 0,
                        CoverageReason::SourceUnavailable,
                    );
                    facts.push(ctx.obs(
                        format!("undecided-sso-team-{}-{}", team.id, member.id),
                        "Member SSO federation state missing",
                        format!(
                            "{} on SSO-enabled team {} omitted the federated flag.",
                            member.email, team.name
                        ),
                        format!("{SOURCE}, team {} member {}", team.name, member.id),
                    ));
                }
            }
        }
    }

    for ent in &sso_enterprises {
        if let Some(err) = inputs.enterprise_members_errors.get(&ent.id).copied() {
            coverage = coverage.and(federated_count > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-ent-members-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/members", ent.name),
                "Enterprise Account view permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(members) = inputs.enterprise_members.get(&ent.id) else {
            coverage = coverage.and(
                federated_count > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        for member in members {
            if is_exempt(&member.email) {
                exempt_count = exempt_count.saturating_add(1);
                continue;
            }
            if member.identity_provider.is_some() {
                federated_count = federated_count.saturating_add(1);
            } else {
                failures.add("enterprise-member", &member.id, &member.id);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-non-sso-ent-{}-{}", ent.id, member.id),
                    "Non-federated Enterprise member",
                    format!(
                        "{} on SSO-enabled Enterprise Account {} has identity_provider: null.",
                        member.email, ent.name
                    ),
                    format!("{SOURCE}, enterprise {} member {}", ent.name, member.id),
                ));
            }
        }
    }

    let total = federated_count
        .saturating_add(exempt_count)
        .saturating_add(failed)
        .saturating_add(undecided);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "SSO federation summary",
            format!(
                "Evaluated {total} member(s) on SSO-enabled scopes: {federated_count} federated, {exempt_count} approved non-federated exemption(s), {failed} unapproved local-password bypass(es), {undecided} unknown."
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || total == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        MEMBERS_SSO_FEDERATED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated SSO federation across {total} member(s) ({failed} bypasses)."),
    );
    failures.attach(result)
}

fn year_month_index(year: i32, month: u32) -> Option<i64> {
    if !(1..=12).contains(&month) {
        return None;
    }
    Some(i64::from(year) * 12 + i64::from(month - 1))
}

fn format_year_month_index(index: i64) -> String {
    let year = index.div_euclid(12);
    let month = index.rem_euclid(12) + 1;
    format!("{year:04}-{month:02}")
}

fn prev_year_month(year: i32, month: u32) -> (i32, u32) {
    if month <= 1 {
        (year.saturating_sub(1), 12)
    } else {
        (year, month - 1)
    }
}

/// Rule 9: `heroku-enterprise-audit-trail-active`
pub(crate) fn eval_enterprise_audit_trail_active(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "enterprise-accounts".to_owned(),
        "audit-trail-archives".to_owned(),
        "audit-trail-events".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.enterprise_accounts_error {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account manage permission with OAuth scope read",
            err,
        ));
    }

    if inputs.enterprise_accounts.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-enterprise-only",
                "Heroku Enterprise required",
                "Enterprise Audit Trail is available only on Heroku Enterprise Accounts.",
                SOURCE,
            ));
        }
        return ctx.finish(
            ENTERPRISE_AUDIT_TRAIL_ACTIVE,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Workspace has no Heroku Enterprise Account; Audit Trail check is plan-gated.",
        );
    }

    let current_ym = (ctx.finished_at.year(), ctx.finished_at.month());
    let prev_ym = prev_year_month(current_ym.0, current_ym.1);
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut verified = 0u32;

    for ent in &inputs.enterprise_accounts {
        let has_manage = ent.permissions.is_empty() || has_enterprise_manage(&ent.permissions);
        if !has_manage {
            coverage = coverage.and(verified > 0, CoverageReason::MissingPermission);
            facts.push(ctx.obs(
                format!("perm-ent-manage-{}", ent.id),
                "Permission missing",
                format!(
                    "Enterprise Account {} requires Enterprise Account manage permission to read Audit Trail events and archives (caller holds: {}).",
                    ent.name,
                    ent.permissions.join(", ")
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
            continue;
        }
        let archives_err = inputs.enterprise_archives_errors.get(&ent.id).copied();
        let events_err = inputs.enterprise_events_errors.get(&ent.id).copied();
        if let Some(err) = archives_err {
            coverage = coverage.and(verified > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-archives-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/archives", ent.name),
                "Enterprise Account manage permission with OAuth scope read",
                err,
            ));
        }
        if let Some(err) = events_err {
            coverage = coverage.and(verified > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-events-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/events", ent.name),
                "Enterprise Account manage permission with OAuth scope read",
                err,
            ));
        }
        if archives_err.is_some() || events_err.is_some() {
            continue;
        }

        let Some(archives) = inputs.enterprise_archives.get(&ent.id) else {
            coverage = coverage.and(verified > 0, CoverageReason::SourceUnavailable);
            continue;
        };
        let events_ok = inputs.enterprise_events.contains_key(&ent.id);
        failures.incomplete |= !events_ok;
        let recent_valid = archives.iter().any(|archive| {
            let ym = (archive.year, archive.month);
            (ym == current_ym || ym == prev_ym)
                && archive.checksum.as_deref().is_some_and(|c| !c.is_empty())
                && archive.size.is_some_and(|size| size > 0)
                && archive.has_url
        });
        let older_than_day = ent
            .created_at
            .is_none_or(|created| ctx.finished_at - created > TimeDelta::days(1));

        if recent_valid && events_ok {
            verified = verified.saturating_add(1);
            facts.push(ctx.obs(
                format!("ok-audit-trail-{}", ent.id),
                "Enterprise Audit Trail active",
                format!(
                    "Enterprise Account {} has {} monthly archive(s) including a valid recent archive, and daily events responded 200 OK.",
                    ent.name,
                    archives.len()
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
        } else if !older_than_day {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("new-ent-{}", ent.id),
                "Newly created Enterprise Account",
                format!(
                    "Enterprise Account {} is less than 24 hours old; Audit Trail archives are generated daily at midnight UTC.",
                    ent.name
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
        } else {
            failures.add("enterprise-account", &ent.id, &ent.name);
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-audit-trail-{}", ent.id),
                "Enterprise Audit Trail inactive or missing valid archive",
                format!(
                    "Enterprise Account {} lacks a valid recent monthly archive (checksum, size > 0, url) or daily events response.",
                    ent.name
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
        }
    }

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || verified == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        ENTERPRISE_AUDIT_TRAIL_ACTIVE,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated Enterprise Audit Trail activity ({verified} active, {failed} failed)."),
    );
    failures.attach(result)
}

/// Rule 10: `heroku-enterprise-audit-archives-retained`
pub(crate) fn eval_enterprise_audit_archives_retained(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "enterprise-accounts".to_owned(),
        "audit-trail-archives".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.enterprise_accounts_error {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account manage permission with OAuth scope read",
            err,
        ));
    }

    if inputs.enterprise_accounts.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-enterprise-only",
                "Heroku Enterprise required",
                "Enterprise Audit Trail monthly archives exist only on Heroku Enterprise Accounts.",
                SOURCE,
            ));
        }
        return ctx.finish(
            ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Workspace has no Heroku Enterprise Account; Audit Trail retention is plan-gated.",
        );
    }

    let Some(min_months) = ctx.params.min_archive_months.filter(|&months| months > 0) else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Retention window not configured",
            "Configure minArchiveMonths to evaluate continuous monthly Enterprise Audit Trail archives (Heroku states no guaranteed retention window).",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "minArchiveMonths is not configured.",
            &["Minimum Audit Trail archive retention"],
        );
    };

    if !valid_archive_months(ctx.finished_at, min_months) {
        facts.push(ctx.obs(
            "invalid-parameter-min-archive-months",
            "Invalid minArchiveMonths parameter",
            format!(
                "minArchiveMonths ({min_months}) exceeds representable calendar date bounds for this run."
            ),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "minArchiveMonths is out of range.",
        );
    }

    // Represent the last `min_months` complete calendar months before `finished_at` as a closed
    // integer range `[start_idx, end_idx]` without allocating `min_months` elements.
    let Some(current_idx) = year_month_index(ctx.finished_at.year(), ctx.finished_at.month())
    else {
        return ctx.finish(
            ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Current calendar month could not be represented.",
        );
    };
    let end_idx = current_idx - 1;
    let start_idx = end_idx - i64::from(min_months - 1);

    let mut failed = 0u32;
    let mut newer_account = 0u32;
    let mut verified = 0u32;

    for ent in &inputs.enterprise_accounts {
        let has_manage = ent.permissions.is_empty() || has_enterprise_manage(&ent.permissions);
        if !has_manage {
            coverage = coverage.and(verified > 0, CoverageReason::MissingPermission);
            facts.push(ctx.obs(
                format!("perm-ent-manage-{}", ent.id),
                "Permission missing",
                format!(
                    "Enterprise Account {} requires Enterprise Account manage permission to list Audit Trail archives.",
                    ent.name
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
            continue;
        }
        if let Some(err) = inputs.enterprise_archives_errors.get(&ent.id).copied() {
            coverage = coverage.and(verified > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-archives-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/archives", ent.name),
                "Enterprise Account manage permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(archives) = inputs.enterprise_archives.get(&ent.id) else {
            coverage = coverage.and(verified > 0, CoverageReason::SourceUnavailable);
            continue;
        };

        let valid_months: BTreeSet<i64> = archives
            .iter()
            .filter(|archive| {
                archive.checksum.as_deref().is_some_and(|c| !c.is_empty())
                    && archive.size.is_some_and(|size| size > 0)
            })
            .filter_map(|archive| year_month_index(archive.year, archive.month))
            .filter(|&idx| (start_idx..=end_idx).contains(&idx))
            .collect();

        let created_idx = ent
            .created_at
            .and_then(|dt| year_month_index(dt.year(), dt.month()));
        let (eff_start, pre_creation_months) = match created_idx {
            Some(ci) if ci > end_idx => (end_idx + 1, min_months),
            Some(ci) if ci > start_idx => (ci, u32::try_from(ci - start_idx).unwrap_or(u32::MAX)),
            _ => (start_idx, 0),
        };
        let (required_count, present_count) = if eff_start <= end_idx {
            (
                u64::try_from(end_idx - eff_start + 1).unwrap_or(0),
                valid_months.range(eff_start..=end_idx).count() as u64,
            )
        } else {
            (0, 0)
        };
        let missing_count = required_count.saturating_sub(present_count);

        failures.incomplete |= pre_creation_months > 0;
        if missing_count > 0 {
            const SAMPLE_LIMIT: usize = 12;
            let mut missing_sample = Vec::new();
            let mut cursor = end_idx;
            while cursor >= eff_start && missing_sample.len() < SAMPLE_LIMIT {
                if !valid_months.contains(&cursor) {
                    missing_sample.push(format_year_month_index(cursor));
                }
                cursor -= 1;
            }
            let detail = if missing_count <= SAMPLE_LIMIT as u64 {
                format!(
                    "Enterprise Account {} is missing valid archives (with checksum and size > 0) for: {}.",
                    ent.name,
                    missing_sample.join(", ")
                )
            } else {
                format!(
                    "Enterprise Account {} is missing {missing_count} monthly archive(s) (with checksum and size > 0), most recently: {}.",
                    ent.name,
                    missing_sample.join(", ")
                )
            };
            failures.add("enterprise-account", &ent.id, &ent.name);
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-archives-missing-{}", ent.id),
                "Missing monthly Audit Trail archive(s)",
                detail,
                format!("{SOURCE}, enterprise account {} archives", ent.name),
            ));
        } else if pre_creation_months > 0 {
            newer_account = newer_account.saturating_add(1);
            facts.push(ctx.obs(
                format!("newer-account-{}", ent.id),
                "Enterprise Account newer than retention window",
                format!(
                    "Enterprise Account {} was created within the {min_months}-month window ({pre_creation_months} month(s) predate account creation); external archive retention cannot be verified via Heroku's API.",
                    ent.name
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
        } else {
            verified = verified.saturating_add(1);
            facts.push(ctx.obs(
                format!("ok-archives-{}", ent.id),
                "Monthly Audit Trail archives continuous",
                format!(
                    "Enterprise Account {} has valid archives covering all {min_months} required complete calendar month(s).",
                    ent.name
                ),
                format!("{SOURCE}, enterprise account {} archives", ent.name),
            ));
        }
    }

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || newer_account > 0 || verified == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= newer_account > 0;
    let result = ctx.finish(
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated {min_months}-month Audit Trail archive continuity ({failed} failure(s))."
        ),
    );
    failures.attach(result)
}

/// Rule 11: `heroku-enterprise-email-domains-restricted`
pub(crate) fn eval_enterprise_email_domains_restricted(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "enterprise-accounts".to_owned(),
        "enterprise-members".to_owned(),
        "team-members".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.enterprise_accounts_error {
        coverage = coverage.and(!inputs.enterprise_accounts.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-enterprise-accounts",
            "GET /enterprise-accounts",
            "Enterprise Account view permission with OAuth scope read",
            err,
        ));
    }

    if inputs.enterprise_accounts.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-enterprise-only",
                "Heroku Enterprise required",
                "required_email_domains exists only on Heroku Enterprise Accounts.",
                SOURCE,
            ));
        }
        return ctx.finish(
            ENTERPRISE_EMAIL_DOMAINS_RESTRICTED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Workspace has no Heroku Enterprise Account; email domain restriction is plan-gated.",
        );
    }

    if let Some(err) = inputs.teams_error
        && err != SourceError::PlanNotIncluded
    {
        coverage = coverage.and(true, coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, true);

    let Some(allowed_domains) = ctx
        .params
        .allowed_email_domains
        .as_deref()
        .filter(|list| !list.is_empty())
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Allowed domains not configured",
            "Configure allowedEmailDomains to verify Enterprise Account required_email_domains and member emails.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            ENTERPRISE_EMAIL_DOMAINS_RESTRICTED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "allowedEmailDomains is not configured.",
            &["Allowed email domains"],
        );
    };

    let approved_external = ctx
        .params
        .approved_external_members
        .as_deref()
        .unwrap_or(&[]);
    let is_allowed_domain = |dom: &str| {
        let lower = dom.trim().to_ascii_lowercase();
        allowed_domains.iter().any(|entry| entry == &lower)
    };
    let is_exempt = |email: &str| {
        let lower = email.trim().to_ascii_lowercase();
        approved_external.iter().any(|entry| entry == &lower)
    };

    let mut failed = 0u32;
    let mut evaluated = 0u32;

    for ent in &inputs.enterprise_accounts {
        evaluated = evaluated.saturating_add(1);
        if ent.required_email_domains.is_empty() {
            failures.add("enterprise-account", &ent.id, &ent.name);
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-ent-domains-empty-{}", ent.id),
                "Enterprise email domains unrestricted",
                format!(
                    "Enterprise Account {} has an empty required_email_domains allowlist.",
                    ent.name
                ),
                format!("{SOURCE}, enterprise account {}", ent.name),
            ));
        } else {
            let unapproved: Vec<&str> = ent
                .required_email_domains
                .iter()
                .filter(|dom| !is_allowed_domain(dom))
                .map(String::as_str)
                .collect();
            if !unapproved.is_empty() {
                failures.add("enterprise-account", &ent.id, &ent.name);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-ent-domains-unapproved-{}", ent.id),
                    "Unapproved Enterprise email domain",
                    format!(
                        "Enterprise Account {} required_email_domains includes unapproved domain(s): {}.",
                        ent.name,
                        unapproved.join(", ")
                    ),
                    format!("{SOURCE}, enterprise account {}", ent.name),
                ));
            }
        }

        if let Some(err) = inputs.enterprise_members_errors.get(&ent.id).copied() {
            coverage = coverage.and(true, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-ent-members-{}", ent.id),
                &format!("GET /enterprise-accounts/{}/members", ent.name),
                "Enterprise Account view permission with OAuth scope read",
                err,
            ));
        } else if let Some(members) = inputs.enterprise_members.get(&ent.id) {
            for member in members {
                if is_exempt(&member.email) {
                    continue;
                }
                let ok = email_domain(&member.email).is_some_and(|dom| is_allowed_domain(&dom));
                if !ok {
                    failures.add("enterprise-member", &member.id, &member.id);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-ent-member-domain-{}-{}", ent.id, member.id),
                        "Member outside allowed email domains",
                        format!(
                            "{} on Enterprise Account {} uses an email domain outside allowedEmailDomains.",
                            member.email, ent.name
                        ),
                        format!("{SOURCE}, enterprise {} member {}", ent.name, member.id),
                    ));
                }
            }
        } else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
        }
    }

    for team in &inputs.teams {
        if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
            coverage = coverage.and(true, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-members-{}", team.id),
                &format!("GET /teams/{}/members", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        if let Some(members) = inputs.team_members.get(&team.id) {
            for member in members {
                if is_exempt(&member.email) {
                    continue;
                }
                let ok = email_domain(&member.email).is_some_and(|dom| is_allowed_domain(&dom));
                if !ok {
                    failures.add("team-member", &member.id, &member.id);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-team-member-domain-{}-{}", team.id, member.id),
                        "Team member outside allowed email domains",
                        format!(
                            "{} on team {} uses an email domain outside allowedEmailDomains.",
                            member.email, team.name
                        ),
                        format!("{SOURCE}, team {} member {}", team.name, member.id),
                    ));
                }
            }
        } else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Enterprise email domain restriction summary",
            format!(
                "Checked {evaluated} Enterprise Account(s) against {} allowed domain(s): {failed} violation(s).",
                allowed_domains.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || evaluated == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let result = ctx.finish(
        ENTERPRISE_EMAIL_DOMAINS_RESTRICTED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated Enterprise email domain restrictions ({failed} violation(s))."),
    );
    failures.attach(result)
}

/// Rule 12: `heroku-team-apps-locked`
pub(crate) fn eval_team_apps_locked(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["teams".to_owned(), "team-apps".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.teams_error {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    if inputs.teams.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-personal-only",
                "Plan limitation",
                "App locking applies only to Heroku Teams and Enterprise Teams.",
                SOURCE,
            ));
        }
        return ctx.finish(
            TEAM_APPS_LOCKED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Teams exist to evaluate team app locks.",
        );
    }

    let filter = ctx
        .params
        .production_apps
        .as_deref()
        .filter(|list| !list.is_empty());
    let mut locked_count = 0u32;
    let mut unlocked = 0u32;
    let mut undecided = 0u32;

    for team in &inputs.teams {
        if let Some(err) = inputs.team_apps_errors.get(&team.id).copied() {
            coverage = coverage.and(locked_count > 0 || unlocked > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-apps-{}", team.id),
                &format!("GET /teams/{}/apps", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(apps) = inputs.team_apps.get(&team.id) else {
            coverage = coverage.and(
                locked_count > 0 || unlocked > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        for app in apps.iter().filter(|app| app.archived_at.is_none()) {
            if let Some(prod) = filter
                && !EvalContext::matches_app(&app.id, &app.name, prod)
            {
                continue;
            }
            match app.locked {
                Some(true) => locked_count = locked_count.saturating_add(1),
                Some(false) => {
                    failures.add("app", &app.id, &app.name);
                    unlocked = unlocked.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-unlocked-{}", app.id),
                        "Unlocked team app",
                        format!(
                            "Active team app {} on team {} has locked: false.",
                            app.name, team.name
                        ),
                        format!("{SOURCE}, team {} app {}", team.name, app.name),
                    ));
                }
                None => {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("unknown-lock-{}", app.id),
                        "App lock state missing",
                        format!(
                            "Active team app {} on team {} did not report locked status.",
                            app.name, team.name
                        ),
                        format!("{SOURCE}, team {} app {}", team.name, app.name),
                    ));
                }
            }
        }
    }

    let total = locked_count
        .saturating_add(unlocked)
        .saturating_add(undecided);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Team app locking summary",
            format!(
                "Checked {total} active in-scope team app(s): {locked_count} locked, {unlocked} unlocked, {undecided} unknown."
            ),
            SOURCE,
        ),
    );

    let outcome = if unlocked > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || total == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        TEAM_APPS_LOCKED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated team app locking across {total} app(s) ({unlocked} unlocked)."),
    );
    failures.attach(result)
}

/// Rule 13: `heroku-stale-team-invitations`
pub(crate) fn eval_stale_team_invitations(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["teams".to_owned(), "team-invitations".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.teams_error {
        coverage = coverage.and(!inputs.teams.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-teams",
            "GET /teams",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    ctx.fold_enterprise_teams_errors(&mut coverage, &mut facts, !inputs.teams.is_empty());

    if inputs.teams.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-personal-only",
                "Plan limitation",
                "Pending team invitations apply only to Heroku Teams and Enterprise Teams.",
                SOURCE,
            ));
        }
        return ctx.finish(
            STALE_TEAM_INVITATIONS,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Teams exist to inspect pending invitations.",
        );
    }

    let Some(max_days) = ctx.params.max_pending_invitation_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Maximum invitation age not configured",
            "Configure maxPendingInvitationDays to evaluate stale pending Heroku Team invitations.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            STALE_TEAM_INVITATIONS,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "maxPendingInvitationDays is not configured.",
            &["Maximum pending invitation age"],
        );
    };
    let cutoff = if valid_day_span(ctx.finished_at, max_days) {
        TimeDelta::try_days(i64::from(max_days))
            .and_then(|delta| ctx.finished_at.checked_sub_signed(delta))
    } else {
        None
    };
    let Some(cutoff) = cutoff else {
        facts.push(ctx.obs(
            "invalid-parameter-max-pending-invitation-days",
            "Invalid maxPendingInvitationDays parameter",
            format!(
                "maxPendingInvitationDays ({max_days}) exceeds representable calendar date bounds for this run."
            ),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            STALE_TEAM_INVITATIONS,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "maxPendingInvitationDays is out of range.",
        );
    };

    let mut stale = 0u32;
    let mut total = 0u32;
    let mut teams_read = 0u32;

    for team in &inputs.teams {
        if let Some(err) = inputs.team_invitations_errors.get(&team.id).copied() {
            coverage = coverage.and(teams_read > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-invitations-{}", team.id),
                &format!("GET /teams/{}/invitations", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(invitations) = inputs.team_invitations.get(&team.id) else {
            coverage = coverage.and(teams_read > 0, CoverageReason::SourceUnavailable);
            continue;
        };
        teams_read = teams_read.saturating_add(1);
        for inv in invitations {
            total = total.saturating_add(1);
            if inv.created_at < cutoff {
                let age = ctx.finished_at - inv.created_at;
                failures.add("invitation", &inv.id, &inv.id);
                stale = stale.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-stale-inv-{}-{}", team.id, inv.id),
                    "Stale pending team invitation",
                    format!(
                        "Pending invitation for {} (role {}) on team {} is {} day(s) old (limit {max_days} days).",
                        inv.user_email,
                        inv.invited_role.as_deref().unwrap_or("unknown"),
                        team.name,
                        age.num_days().max(0),
                    ),
                    format!("{SOURCE}, team {} invitation {}", team.name, inv.id),
                ));
            }
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Pending invitations summary",
            format!(
                "Inspected {total} pending invitation(s) across {teams_read} team(s): {stale} older than {max_days} day(s)."
            ),
            SOURCE,
        ),
    );

    let outcome = if stale > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || teams_read == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let result = ctx.finish(
        STALE_TEAM_INVITATIONS,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {total} pending team invitation(s) ({stale} stale)."),
    );
    failures.attach(result)
}

/// Rule 14: `heroku-connector-account-oauth-tokens-scoped-and-rotated`
pub(crate) fn eval_connector_oauth_tokens(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["calling-account-oauth-authorizations".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.oauth_authorizations_error {
        coverage = coverage.and(
            !inputs.oauth_authorizations.is_empty(),
            coverage_reason(err),
        );
        facts.push(ctx.error_obs(
            "gap-oauth-authorizations",
            "GET /oauth/authorizations",
            "Calling-account OAuth authorization listing (do not escalate token scope to global)",
            err,
        ));
    }

    let Some(max_age) = ctx.params.max_token_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Maximum token age not configured",
            "Configure maxTokenAgeDays to evaluate OAuth authorization rotation on the calling connector account.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "maxTokenAgeDays is not configured.",
            &["Maximum OAuth token age"],
        );
    };

    let require_expiry = ctx.params.require_token_expiry == Some(true);
    let cutoff = if valid_day_span(ctx.finished_at, max_age) {
        TimeDelta::try_days(i64::from(max_age))
            .and_then(|delta| ctx.finished_at.checked_sub_signed(delta))
    } else {
        None
    };
    let Some(cutoff) = cutoff else {
        facts.push(ctx.obs(
            "invalid-parameter-max-token-age-days",
            "Invalid maxTokenAgeDays parameter",
            format!(
                "maxTokenAgeDays ({max_age}) exceeds representable calendar date bounds for this run."
            ),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "maxTokenAgeDays is out of range.",
        );
    };
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut total = 0u32;

    for auth in &inputs.oauth_authorizations {
        total = total.saturating_add(1);
        let broad_scopes: Vec<&str> = auth
            .scope
            .iter()
            .filter(|sc| {
                let lower = sc.trim().to_ascii_lowercase();
                // Heroku OAuth scopes: `read-protected` grants plaintext access to runtime config
                // vars (secrets), alongside `global`, `write`, and `write-protected`.
                // Source: https://devcenter.heroku.com/articles/oauth
                matches!(
                    lower.as_str(),
                    "global" | "write" | "write-protected" | "read-protected"
                )
            })
            .map(String::as_str)
            .collect();
        let timestamp = auth.updated_at.or(auth.created_at);
        let too_old = timestamp.is_some_and(|ts| ts < cutoff);
        let missing_expiry = require_expiry && auth.access_token_expires_in.is_none();

        failures.incomplete |= timestamp.is_none();
        if !broad_scopes.is_empty() || too_old || missing_expiry {
            failures.add("oauth-authorization", &auth.id, &auth.id);
            failed = failed.saturating_add(1);
            let mut reasons = Vec::new();
            if !broad_scopes.is_empty() {
                reasons.push(format!("broad scope(s): {}", broad_scopes.join(", ")));
            }
            if too_old {
                let age = timestamp.map_or(0, |ts| (ctx.finished_at - ts).num_days().max(0));
                reasons.push(format!("age {age} day(s) exceeds {max_age} day(s)"));
            }
            if missing_expiry {
                reasons.push("indefinite lifetime (access_token.expires_in is null)".to_owned());
            }
            facts.push(ctx.obs(
                format!("fail-oauth-{}", auth.id),
                "Non-compliant calling-account OAuth authorization",
                format!(
                    "Authorization {} ({}) failed: {}.",
                    auth.id,
                    auth.description.as_deref().unwrap_or("no description"),
                    reasons.join("; ")
                ),
                format!("{SOURCE}, oauth authorization {}", auth.id),
            ));
        } else if timestamp.is_none() {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("undecided-oauth-{}", auth.id),
                "OAuth authorization timestamp missing",
                format!(
                    "Authorization {} omitted both updated_at and created_at.",
                    auth.id
                ),
                format!("{SOURCE}, oauth authorization {}", auth.id),
            ));
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Calling-account OAuth authorizations summary",
            format!(
                "Calling account only (not organisation-wide): inspected {total} authorization(s), {failed} violation(s), {undecided} undecided."
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {total} calling-account OAuth authorization(s) ({failed} failed)."),
    );
    failures.attach(result)
}

/// Rule 15: `heroku-connector-account-no-stale-ssh-keys`
pub(crate) fn eval_connector_ssh_keys(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["calling-account-ssh-keys".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.ssh_keys_error {
        coverage = coverage.and(!inputs.ssh_keys.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-ssh-keys",
            "GET /account/keys",
            "Calling-account SSH key listing (do not escalate token scope to global)",
            err,
        ));
    }

    let approved = ctx.params.approved_key_fingerprints.as_deref();
    let max_age = ctx.params.max_ssh_key_age_days;
    let age_cutoff = if let Some(days) = max_age {
        let cutoff = if valid_day_span(ctx.finished_at, days) {
            TimeDelta::try_days(i64::from(days))
                .and_then(|delta| ctx.finished_at.checked_sub_signed(delta))
        } else {
            None
        };
        let Some(cutoff) = cutoff else {
            facts.push(ctx.obs(
                "invalid-parameter-max-ssh-key-age-days",
                "Invalid maxSshKeyAgeDays parameter",
                format!(
                    "maxSshKeyAgeDays ({days}) exceeds representable calendar date bounds for this run."
                ),
                "Open Compliance Heroku parameters",
            ));
            return ctx.finish(
                CONNECTOR_NO_STALE_SSH_KEYS,
                scope,
                coverage,
                Outcome::InsufficientEvidence,
                facts,
                "maxSshKeyAgeDays is out of range.",
            );
        };
        Some(cutoff)
    } else {
        None
    };

    if inputs.ssh_keys.is_empty() {
        facts.insert(
            0,
            ctx.obs(
                "summary",
                "Calling-account SSH keys summary",
                "Calling account only (not organisation-wide): 0 SSH keys attached.",
                SOURCE,
            ),
        );
        let outcome = if coverage.state() == CoverageState::Complete {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        };
        return ctx.finish(
            CONNECTOR_NO_STALE_SSH_KEYS,
            scope,
            coverage,
            outcome,
            facts,
            "Calling Heroku account holds zero SSH keys.",
        );
    }

    let mut failed = 0u32;
    let mut undecided = 0u32;

    for key in &inputs.ssh_keys {
        let fp = key.fingerprint.trim().to_ascii_lowercase();
        let unapproved = approved.is_some_and(|list| !list.iter().any(|entry| entry == &fp));
        let ts = key.updated_at.or(key.created_at);
        let stale = age_cutoff.is_some_and(|cutoff| ts.is_some_and(|at| at < cutoff));
        failures.incomplete |= ts.is_none();
        if unapproved || stale {
            failures.add("ssh-key", &key.id, &key.id);
            failed = failed.saturating_add(1);
            let mut reasons = Vec::new();
            if unapproved {
                reasons.push("fingerprint not in approvedKeyFingerprints".to_owned());
            }
            if stale {
                let age = ts.map_or(0, |at| (ctx.finished_at - at).num_days().max(0));
                reasons.push(format!(
                    "age {age} day(s) exceeds {} day(s)",
                    max_age.unwrap_or_default()
                ));
            }
            facts.push(ctx.obs(
                format!("fail-ssh-key-{}", key.id),
                "Unapproved or stale SSH key",
                format!(
                    "Calling-account SSH key {} ({}) failed: {}.",
                    key.id,
                    key.fingerprint,
                    reasons.join("; ")
                ),
                format!("{SOURCE}, ssh key {}", key.id),
            ));
        } else if ts.is_none() && max_age.is_some() {
            undecided = undecided.saturating_add(1);
        }
    }

    let mut missing_params = Vec::new();
    let mut blocking_settings: Vec<&str> = Vec::new();
    if approved.is_none() {
        missing_params.push("approvedKeyFingerprints");
        blocking_settings.push("Approved SSH key fingerprints");
    }
    if max_age.is_none() {
        missing_params.push("maxSshKeyAgeDays");
        blocking_settings.push("Maximum SSH key age");
    }
    if !missing_params.is_empty() && failed == 0 {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    if !missing_params.is_empty() {
        facts.push(ctx.obs(
            "missing-parameters",
            "SSH key policy parameters unset",
            format!(
                "Calling account holds {} SSH key(s); configure {} to approve or bound them.",
                inputs.ssh_keys.len(),
                missing_params.join(", ")
            ),
            "Open Compliance Heroku parameters",
        ));
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Calling-account SSH keys summary",
            format!(
                "Calling account only (not organisation-wide): {} SSH key(s) found, {failed} non-compliant.",
                inputs.ssh_keys.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete
        || !missing_params.is_empty()
        || undecided > 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= !missing_params.is_empty() || undecided > 0;
    let result = ctx.finish_with_blocking_settings(
        CONNECTOR_NO_STALE_SSH_KEYS,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated {} calling-account SSH key(s) ({failed} non-compliant).",
            inputs.ssh_keys.len()
        ),
        &blocking_settings,
    );
    failures.attach(result)
}
