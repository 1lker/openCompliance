//! Access, identity, governance, and Enterprise Audit Trail rules (Rules 1-15).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Datelike, Days, Duration, NaiveDate};

use super::{
    ADMIN_COUNT_BOUNDED, ADMINS_MFA_OR_SSO, ALL_MEMBERS_MFA_OR_SSO, APP_COLLABORATORS_AUTHORIZED,
    CONNECTOR_NO_STALE_SSH_KEYS, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
    ENTERPRISE_AUDIT_ARCHIVES_RETAINED, ENTERPRISE_AUDIT_TRAIL_ACTIVE,
    ENTERPRISE_EMAIL_DOMAINS_RESTRICTED, EvalContext, LEAVERS_REMOVED, MEMBERS_SSO_FEDERATED,
    SOURCE, SSO_CONFIGURED, STALE_TEAM_INVITATIONS, TEAM_APPS_LOCKED,
    TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE, coverage_reason, email_domain,
};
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

    ctx.finish(
        rule,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated MFA/SSO for {total} {subject} ({failed} non-compliant)."),
    )
}

/// Rule 1: `heroku-admins-mfa-or-sso`
pub(crate) fn eval_admins_mfa_or_sso(ctx: &EvalContext<'_>) -> CheckResult {
    eval_member_mfa_or_sso(ctx, ADMINS_MFA_OR_SSO, true)
}

/// Rule 2: `heroku-all-members-mfa-or-sso`
pub(crate) fn eval_all_members_mfa_or_sso(ctx: &EvalContext<'_>) -> CheckResult {
    eval_member_mfa_or_sso(ctx, ALL_MEMBERS_MFA_OR_SSO, false)
}

fn hr_provider_label(provider: Option<Provider>) -> &'static str {
    match provider {
        Some(Provider::Rippling) => "Rippling",
        Some(other) => other.as_str(),
        None => "HR roster",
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
    let mut facts = Vec::new();
    let mut coverage = Coverage::complete();

    let Some(roster) = inputs.hr_roster.as_ref().filter(|roster| roster.complete) else {
        let detail = match &inputs.hr_roster {
            None => "No HR connector has recorded a people roster for this workspace yet. Connect an HR connector (such as Rippling), run it until its roster is complete, and run this check again.".to_owned(),
            Some(partial) => format!(
                "The latest people roster from {} ({}) was not read in full, so no leaver can be judged.",
                hr_provider_label(inputs.hr_roster_provider),
                partial.as_of.format("%-d %b %Y, %H:%M UTC"),
            ),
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
        return ctx.finish(
            LEAVERS_REMOVED,
            scope,
            Coverage::interrupted(false, CoverageReason::UnconfirmedRoster),
            Outcome::InsufficientEvidence,
            facts,
            "Cannot evaluate Heroku leaver removal because leaverGraceDays is not configured.",
        );
    };

    // Collect Heroku access surfaces keyed by normalized lowercase email.
    let mut surfaces: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-apps",
            "GET /apps",
            "OAuth scope read",
            err,
        ));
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
        }
        if let Some(members) = inputs.team_members.get(&team.id) {
            for member in members {
                observed_any = true;
                let email = member.email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces.entry(email).or_default().push(format!(
                        "Team {} member (role {})",
                        team.name,
                        member.member_role.as_deref().unwrap_or("unknown")
                    ));
                }
            }
        }
        if let Some(err) = inputs.team_invitations_errors.get(&team.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-invitations-{}", team.id),
                &format!("GET /teams/{}/invitations", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
        }
        if let Some(invitations) = inputs.team_invitations.get(&team.id) {
            for inv in invitations {
                observed_any = true;
                let email = inv.user_email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces
                        .entry(email)
                        .or_default()
                        .push(format!("Pending invitation on team {}", team.name));
                }
            }
        }
        if let Some(err) = inputs.team_apps_errors.get(&team.id).copied() {
            coverage = coverage.and(observed_any, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-apps-{}", team.id),
                &format!("GET /teams/{}/apps", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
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
        }
        if let Some(members) = inputs.enterprise_members.get(&ent.id) {
            for member in members {
                observed_any = true;
                let email = member.email.trim().to_ascii_lowercase();
                if !email.is_empty() {
                    surfaces.entry(email).or_default().push(format!(
                        "Enterprise Account {} member ({})",
                        ent.name,
                        member.permissions.join(", ")
                    ));
                }
            }
        }
    }

    let app_names: BTreeMap<&str, &str> = inputs
        .apps
        .iter()
        .map(|app| (app.id.as_str(), app.name.as_str()))
        .collect();
    for (app_id, err) in &inputs.app_collaborators_errors {
        coverage = coverage.and(observed_any, coverage_reason(*err));
        let app_name = app_names.get(app_id.as_str()).copied().unwrap_or(app_id);
        facts.push(ctx.error_obs(
            format!("gap-app-collab-{app_id}"),
            &format!("GET /apps/{app_name}/collaborators"),
            "Team viewer role or App View permission with OAuth scope read",
            *err,
        ));
    }
    for (app_id, collabs) in &inputs.app_collaborators {
        let app_name = app_names.get(app_id.as_str()).copied().unwrap_or(app_id);
        for collab in collabs {
            observed_any = true;
            let email = collab.user_email.trim().to_ascii_lowercase();
            if !email.is_empty() {
                surfaces
                    .entry(email)
                    .or_default()
                    .push(format!("Collaborator on app {app_name}"));
            }
        }
    }

    // Count work_email occurrences across the HR roster to detect ambiguous matches.
    let mut email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &roster.people {
        if let Some(email) = person.key(MatchKey::WorkEmail) {
            *email_counts.entry(email).or_default() += 1;
        }
    }

    let today = ctx.finished_at.date_naive();
    let due = |end: NaiveDate, days: u32| -> bool {
        end.checked_add_days(Days::new(u64::from(days)))
            .is_some_and(|last| last < today)
    };

    let mut failed = 0u32;
    let mut passed = 0u32;
    let mut not_due = 0u32;
    let mut undecided = 0u32;

    for person in roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
    {
        let Some(email) = person.key(MatchKey::WorkEmail) else {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("leaver-no-email-{}", person.id),
                "Leaver missing work email",
                format!(
                    "Terminated HR person {} has no work email recorded, so Heroku access cannot be matched.",
                    person.id
                ),
                "Open Compliance HR people roster",
            ));
            continue;
        };
        if email_counts.get(&email).copied().unwrap_or(0) > 1 {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("leaver-ambiguous-{}", person.id),
                "Ambiguous HR email",
                format!(
                    "Multiple HR people share work email {email}; cannot unambiguously attribute Heroku access."
                ),
                "Open Compliance HR people roster",
            ));
            continue;
        }
        let Some(found) = surfaces.get(&email) else {
            passed = passed.saturating_add(1);
            continue;
        };
        let found_list = found.join("; ");
        match person.end_date {
            None => {
                undecided = undecided.saturating_add(1);
                facts.push(ctx.obs(
                    format!("leaver-no-end-date-{}", person.id),
                    "Leaver missing end date",
                    format!(
                        "{email} is marked terminated with no end date recorded and still appears on Heroku: {found_list}."
                    ),
                    format!("{SOURCE} and HR roster"),
                ));
            }
            Some(end) if due(end, grace) => {
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("leaver-active-{}", person.id),
                    "Leaver retains Heroku access",
                    format!(
                        "{email} left on {end} (past {grace}-day grace window) and still appears on Heroku: {found_list}."
                    ),
                    format!("{SOURCE} and HR roster"),
                ));
            }
            Some(_) => {
                not_due = not_due.saturating_add(1);
            }
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Heroku leavers summary",
            format!(
                "HR roster ({}): {passed} removed, {failed} active past grace, {not_due} within grace/not yet due, {undecided} undecided.",
                hr_provider_label(inputs.hr_roster_provider),
            ),
            format!("{SOURCE} and HR roster"),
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

    ctx.finish(
        LEAVERS_REMOVED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated HR leaver removal across Heroku surfaces ({failed} still active)."),
    )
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
    let mut evaluated = 0u32;

    if !inputs.teams.is_empty() {
        let team_bounds = match (ctx.params.min_team_admins, ctx.params.max_team_admins) {
            (Some(min), Some(max)) if min <= max => Some((min, max)),
            (Some(_), Some(_)) => {
                missing_params.push("valid minTeamAdmins <= maxTeamAdmins");
                None
            }
            _ => {
                if ctx.params.min_team_admins.is_none() {
                    missing_params.push("minTeamAdmins");
                }
                if ctx.params.max_team_admins.is_none() {
                    missing_params.push("maxTeamAdmins");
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
                None
            }
            _ => {
                if ctx.params.min_enterprise_managers.is_none() {
                    missing_params.push("minEnterpriseManagers");
                }
                if ctx.params.max_enterprise_managers.is_none() {
                    missing_params.push("maxEnterpriseManagers");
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

    ctx.finish(
        ADMIN_COUNT_BOUNDED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated admin bounds across {evaluated} team/enterprise scope(s) ({failed} out of bounds)."),
    )
}

/// Rule 5: `heroku-team-default-role-least-privilege`
pub(crate) fn eval_team_default_role_least_privilege(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["teams".to_owned(), "team-preferences".to_owned()];
    let mut coverage = Coverage::complete();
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
            TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE,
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
        let violates = match default_role.as_deref() {
            Some("admin") => true,
            Some(role_val) => allowed.is_some_and(|list| !list.iter().any(|item| item == role_val)),
            None => false,
        };
        if violates {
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
    }

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || evaluated == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    ctx.finish(
        TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated default team role across {evaluated} Heroku Team(s) ({failed} failed)."),
    )
}

/// Rule 6: `heroku-app-collaborators-authorized`
pub(crate) fn eval_app_collaborators_authorized(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "collaborators".to_owned()];
    let mut coverage = Coverage::complete();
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

    let approved_emails = ctx.params.approved_collaborator_emails.as_deref();
    let allowed_domains = ctx.params.allowed_collaborator_domains.as_deref();
    if approved_emails.is_none() && allowed_domains.is_none() {
        facts.push(ctx.obs(
            "missing-parameters",
            "Approval policy not configured",
            "Configure approvedCollaboratorEmails (use an empty list to forbid all external collaborators) and/or allowedCollaboratorDomains.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            APP_COLLABORATORS_AUTHORIZED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Cannot evaluate external app collaborators until approvedCollaboratorEmails or allowedCollaboratorDomains is configured.",
        );
    }

    // Index team member emails per team ID/name.
    let mut team_member_emails: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for team in &inputs.teams {
        if let Some(err) = inputs.team_members_errors.get(&team.id).copied() {
            coverage = coverage.and(!team_member_emails.is_empty(), coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-members-{}", team.id),
                &format!("GET /teams/{}/members", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        let emails: BTreeSet<String> = inputs
            .team_members
            .get(&team.id)
            .into_iter()
            .flatten()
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
        .map(|account| account.email.trim().to_ascii_lowercase());
    let mut external_total = 0u32;
    let mut unapproved = 0u32;
    let mut evaluated_apps = 0u32;

    for app in &active_apps {
        if let Some(err) = inputs.app_collaborators_errors.get(&app.id).copied() {
            coverage = coverage.and(evaluated_apps > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-collab-{}", app.id),
                &format!("GET /apps/{}/collaborators", app.name),
                "Team viewer role or App View permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(collabs) = inputs.app_collaborators.get(&app.id) else {
            coverage = coverage.and(evaluated_apps > 0, CoverageReason::SourceUnavailable);
            continue;
        };
        evaluated_apps = evaluated_apps.saturating_add(1);
        let roster = app
            .team_id
            .as_ref()
            .and_then(|tid| team_member_emails.get(tid))
            .or_else(|| {
                app.team_name
                    .as_ref()
                    .and_then(|name| team_member_emails.get(&name.to_ascii_lowercase()))
            });

        for collab in collabs {
            let email = collab.user_email.trim().to_ascii_lowercase();
            let is_external = if let Some(members) = roster {
                collab
                    .collaborator_role
                    .as_deref()
                    .is_some_and(|val| val.eq_ignore_ascii_case("collaborator"))
                    || !members.contains(&email)
            } else {
                self_email.as_deref() != Some(email.as_str())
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
                "Inspected {evaluated_apps} active app(s): {external_total} external collaborator(s) found, {unapproved} unapproved."
            ),
            SOURCE,
        ),
    );

    let outcome = if unapproved > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || evaluated_apps == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    ctx.finish(
        APP_COLLABORATORS_AUTHORIZED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {external_total} external collaborator(s) across {evaluated_apps} app(s) ({unapproved} unapproved)."),
    )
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
            let mut has_parse_error = false;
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
                } else if let Some(not_after) = idp.certificate_not_after {
                    if not_after > ctx.finished_at {
                        has_valid_cert = true;
                    } else {
                        has_expired_cert = true;
                    }
                }
            }
            if !has_valid_cert && has_expired_cert {
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-idp-cert-expired-{}", team.id),
                    "Expired SAML signing certificate",
                    format!(
                        "All SAML signing certificates returned for team {} are expired as of {}.",
                        team.name,
                        ctx.finished_at.format("%-d %b %Y")
                    ),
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
            }
        }
    }

    if inputs.teams.is_empty() && !enterprise_has_idp {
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

    ctx.finish(
        SSO_CONFIGURED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated SAML SSO configuration ({failed} failure(s))."),
    )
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
            if member.federated == Some(true) && member.identity_provider.is_some() {
                federated_count = federated_count.saturating_add(1);
            } else {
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
        .saturating_add(failed);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "SSO federation summary",
            format!(
                "Evaluated {total} member(s) on SSO-enabled scopes: {federated_count} federated, {exempt_count} approved non-federated exemption(s), {failed} unapproved local-password bypass(es)."
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || total == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    ctx.finish(
        MEMBERS_SSO_FEDERATED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated SSO federation across {total} member(s) ({failed} bypasses)."),
    )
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
            if err == SourceError::InvalidResponse {
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-events-invalid-{}", ent.id),
                    "Invalid Audit Trail events response",
                    format!(
                        "Enterprise Account {} returned an invalid events payload.",
                        ent.name
                    ),
                    format!("{SOURCE}, enterprise account {} events", ent.name),
                ));
            } else {
                coverage = coverage.and(verified > 0, coverage_reason(err));
                facts.push(ctx.error_obs(
                    format!("gap-events-{}", ent.id),
                    &format!("GET /enterprise-accounts/{}/events", ent.name),
                    "Enterprise Account manage permission with OAuth scope read",
                    err,
                ));
            }
        }
        if archives_err.is_some() || events_err.is_some() {
            continue;
        }

        let Some(archives) = inputs.enterprise_archives.get(&ent.id) else {
            coverage = coverage.and(verified > 0, CoverageReason::SourceUnavailable);
            continue;
        };
        let events_ok = inputs.enterprise_events.contains_key(&ent.id);
        let recent_valid = archives.iter().any(|archive| {
            let ym = (archive.year, archive.month);
            (ym == current_ym || ym == prev_ym)
                && archive.checksum.as_deref().is_some_and(|c| !c.is_empty())
                && archive.size.is_some_and(|size| size > 0)
                && archive.has_url
        });
        let older_than_day = ent
            .created_at
            .is_none_or(|created| ctx.finished_at - created > Duration::days(1));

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

    ctx.finish(
        ENTERPRISE_AUDIT_TRAIL_ACTIVE,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated Enterprise Audit Trail activity ({verified} active, {failed} failed)."),
    )
}

/// Rule 10: `heroku-enterprise-audit-archives-retained`
pub(crate) fn eval_enterprise_audit_archives_retained(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "enterprise-accounts".to_owned(),
        "audit-trail-archives".to_owned(),
    ];
    let mut coverage = Coverage::complete();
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
        facts.push(ctx.obs(
            "missing-parameter",
            "Retention window not configured",
            "Configure minArchiveMonths to evaluate continuous monthly Enterprise Audit Trail archives (Heroku states no guaranteed retention window).",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "minArchiveMonths is not configured.",
        );
    };

    // Build the exact list of the last `min_months` complete calendar months before `finished_at`.
    let mut window = Vec::with_capacity(usize::try_from(min_months).unwrap_or(0));
    let mut cursor = (ctx.finished_at.year(), ctx.finished_at.month());
    for _ in 0..min_months {
        cursor = prev_year_month(cursor.0, cursor.1);
        window.push(cursor);
    }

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

        let valid_months: BTreeSet<(i32, u32)> = archives
            .iter()
            .filter(|archive| {
                archive.checksum.as_deref().is_some_and(|c| !c.is_empty())
                    && archive.size.is_some_and(|size| size > 0)
            })
            .map(|archive| (archive.year, archive.month))
            .collect();

        let created_ym = ent.created_at.map(|dt| (dt.year(), dt.month()));
        let mut missing_after_creation = Vec::new();
        let mut pre_creation_months = 0u32;
        for &(year, month) in &window {
            let before_creation = created_ym.is_some_and(|(cy, cm)| (year, month) < (cy, cm));
            if before_creation {
                pre_creation_months = pre_creation_months.saturating_add(1);
                continue;
            }
            if !valid_months.contains(&(year, month)) {
                missing_after_creation.push(format!("{year:04}-{month:02}"));
            }
        }

        if !missing_after_creation.is_empty() {
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-archives-missing-{}", ent.id),
                "Missing monthly Audit Trail archive(s)",
                format!(
                    "Enterprise Account {} is missing valid archives (with checksum and size > 0) for: {}.",
                    ent.name,
                    missing_after_creation.join(", ")
                ),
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

    ctx.finish(
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {min_months}-month Audit Trail archive continuity ({failed} failure(s))."),
    )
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

    let Some(allowed_domains) = ctx
        .params
        .allowed_email_domains
        .as_deref()
        .filter(|list| !list.is_empty())
    else {
        facts.push(ctx.obs(
            "missing-parameter",
            "Allowed domains not configured",
            "Configure allowedEmailDomains to verify Enterprise Account required_email_domains and member emails.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            ENTERPRISE_EMAIL_DOMAINS_RESTRICTED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "allowedEmailDomains is not configured.",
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

    ctx.finish(
        ENTERPRISE_EMAIL_DOMAINS_RESTRICTED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated Enterprise email domain restrictions ({failed} violation(s))."),
    )
}

/// Rule 12: `heroku-team-apps-locked`
pub(crate) fn eval_team_apps_locked(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["teams".to_owned(), "team-apps".to_owned()];
    let mut coverage = Coverage::complete();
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

    ctx.finish(
        TEAM_APPS_LOCKED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated team app locking across {total} app(s) ({unlocked} unlocked)."),
    )
}

/// Rule 13: `heroku-stale-team-invitations`
pub(crate) fn eval_stale_team_invitations(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["teams".to_owned(), "team-invitations".to_owned()];
    let mut coverage = Coverage::complete();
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
        facts.push(ctx.obs(
            "missing-parameter",
            "Maximum invitation age not configured",
            "Configure maxPendingInvitationDays to evaluate stale pending Heroku Team invitations.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            STALE_TEAM_INVITATIONS,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "maxPendingInvitationDays is not configured.",
        );
    };

    let limit = Duration::days(i64::from(max_days));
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
            let age = ctx.finished_at - inv.created_at;
            if age > limit {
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

    ctx.finish(
        STALE_TEAM_INVITATIONS,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {total} pending team invitation(s) ({stale} stale)."),
    )
}

/// Rule 14: `heroku-connector-account-oauth-tokens-scoped-and-rotated`
pub(crate) fn eval_connector_oauth_tokens(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["calling-account-oauth-authorizations".to_owned()];
    let mut coverage = Coverage::complete();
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
        facts.push(ctx.obs(
            "missing-parameter",
            "Maximum token age not configured",
            "Configure maxTokenAgeDays to evaluate OAuth authorization rotation on the calling connector account.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "maxTokenAgeDays is not configured.",
        );
    };

    let require_expiry = ctx.params.require_token_expiry == Some(true);
    let limit = Duration::days(i64::from(max_age));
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
                matches!(lower.as_str(), "global" | "write" | "write-protected")
            })
            .map(String::as_str)
            .collect();
        let timestamp = auth.updated_at.or(auth.created_at);
        let too_old = timestamp.is_some_and(|ts| ctx.finished_at - ts > limit);
        let missing_expiry = require_expiry && auth.access_token_expires_in.is_none();

        if !broad_scopes.is_empty() || too_old || missing_expiry {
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

    ctx.finish(
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {total} calling-account OAuth authorization(s) ({failed} failed)."),
    )
}

/// Rule 15: `heroku-connector-account-no-stale-ssh-keys`
pub(crate) fn eval_connector_ssh_keys(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["calling-account-ssh-keys".to_owned()];
    let mut coverage = Coverage::complete();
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

    let approved = ctx.params.approved_key_fingerprints.as_deref();
    let max_age = ctx.params.max_ssh_key_age_days;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for key in &inputs.ssh_keys {
        let fp = key.fingerprint.trim().to_ascii_lowercase();
        let unapproved = approved.is_some_and(|list| !list.iter().any(|entry| entry == &fp));
        let ts = key.updated_at.or(key.created_at);
        let stale = max_age.is_some_and(|days| {
            ts.is_some_and(|at| ctx.finished_at - at > Duration::days(i64::from(days)))
        });
        if unapproved || stale {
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
    if approved.is_none() {
        missing_params.push("approvedKeyFingerprints");
    }
    if max_age.is_none() {
        missing_params.push("maxSshKeyAgeDays");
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

    ctx.finish(
        CONNECTOR_NO_STALE_SSH_KEYS,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated {} calling-account SSH key(s) ({failed} non-compliant).",
            inputs.ssh_keys.len()
        ),
    )
}
