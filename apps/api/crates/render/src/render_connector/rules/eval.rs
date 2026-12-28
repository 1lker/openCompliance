//! Pure evaluation functions for all 29 Render compliance rules.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
};

use chrono::{DateTime, Days, NaiveDate, TimeDelta, Utc};

use super::{
    ADMIN_COUNT, ADMIN_COUNT_V1, ADMINS_MFA, ALL_MEMBERS_MFA, COLLECTOR_VERSION,
    CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED, CUSTOM_DOMAINS_VERIFIED,
    DEFAULT_KV_PERSISTENCE_MODES, DEFAULT_MAX_CREDENTIAL_AGE_DAYS, DEFAULT_MAX_SNAPSHOT_AGE_HOURS,
    DEFAULT_MIN_KEY_VALUE_MAJOR_VERSION, DEFAULT_MIN_POSTGRES_MAJOR_VERSION,
    DISKS_SNAPSHOTS_RECENT, ENV_GROUPS_SCOPED_TO_ENVIRONMENTS, ENVIRONMENT_NETWORK_ISOLATION,
    Inputs, KEY_VALUE_IP_ALLOWLIST_RESTRICTED, KEY_VALUE_PERSISTENCE_ENABLED,
    KEY_VALUE_SUPPORTED_ENGINE, LEAVERS_REMOVED, LEAVERS_REMOVED_V1, LOG_STREAM_CONFIGURED,
    MEMBERS_ALLOWED_DOMAINS, MEMBERS_ALLOWED_DOMAINS_V1, MEMBERS_LINKED_TO_PEOPLE,
    MEMBERS_LINKED_TO_PEOPLE_V1, NO_INACTIVE_MEMBERS, NO_INACTIVE_MEMBERS_V1,
    ORG_AUDIT_LOGS_ACTIVE, Owner, OwnerLogStream, POSTGRES_CREDENTIAL_ROTATION,
    POSTGRES_HIGH_AVAILABILITY, POSTGRES_IP_ALLOWLIST_RESTRICTED, POSTGRES_PITR_AVAILABLE,
    POSTGRES_STORAGE_AUTOSCALING, POSTGRES_STORAGE_AUTOSCALING_V1, POSTGRES_SUPPORTED_VERSION,
    PRODUCTION_ENVIRONMENTS_PROTECTED, PUBLIC_SERVICES_APPROVED, Parameters, Plan,
    RENDER_AUDIT_LOG_MAX_RETENTION_DAYS, RENDER_PITR_MAX_RETENTION_DAYS, RULES, RuleAssessment,
    SCOPE_AUDIT_LOGS_READ, SCOPE_ENV_GROUPS_READ, SCOPE_KEY_VALUE_READ, SCOPE_ORG_AUDIT_KEY,
    SCOPE_POSTGRES_READ, SCOPE_PROJECTS_READ, SCOPE_SERVICES_READ, SCOPE_WORKSPACES_READ,
    SERVICES_DEPLOY_AFTER_CI_OR_MANUAL, STATIC_SITES_HSTS_HEADER, SourceError, TARGET_DEFAULT,
    TeamMember, WEB_SERVICES_IP_ALLOWLIST_RESTRICTED, WEB_SERVICES_IP_ALLOWLIST_RESTRICTED_V1,
    WORKSPACE_AUDIT_LOGS_ACTIVE, coverage_reason,
};
use crate::connector_contract::leavers::leaver_key;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome, Provider, RuleIdentity,
        Target, passed_unless_empty, portable,
    },
    hr_roster::{MatchKey, Status as HrStatus},
    people_list,
};

const SOURCE_API: &str = "Render Public API v1";

/// Worst-case 64-byte valid workspace ID (`valid_id` max length) used when trimming observations
/// with `portable::fits` so any valid workspace ID is guaranteed to fit within `portable::MAX_BYTES`.
const MAX_LEN_WORKSPACE_ID: &str =
    "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct EvalVersions {
    pub(super) leavers_removed_v1: bool,
    pub(super) admin_count_v1: bool,
    pub(super) members_linked_to_people_v1: bool,
    pub(super) members_allowed_domains_v1: bool,
    pub(super) no_inactive_members_v1: bool,
    pub(super) web_services_ip_allowlist_v1: bool,
    pub(super) postgres_storage_autoscaling_v1: bool,
}

impl EvalVersions {
    pub(super) const fn current() -> Self {
        Self {
            leavers_removed_v1: false,
            admin_count_v1: false,
            members_linked_to_people_v1: false,
            members_allowed_domains_v1: false,
            no_inactive_members_v1: false,
            web_services_ip_allowlist_v1: false,
            postgres_storage_autoscaling_v1: false,
        }
    }

    pub(super) fn from_assessments(assessments: &[RuleAssessment]) -> Self {
        let is_v1 = |v1_rule: RuleIdentity| {
            assessments
                .iter()
                .find(|entry| entry.rule_id == v1_rule.id)
                .is_some_and(|entry| entry.rule_version == v1_rule.version)
        };
        Self {
            leavers_removed_v1: is_v1(LEAVERS_REMOVED_V1),
            admin_count_v1: is_v1(ADMIN_COUNT_V1),
            members_linked_to_people_v1: is_v1(MEMBERS_LINKED_TO_PEOPLE_V1),
            members_allowed_domains_v1: is_v1(MEMBERS_ALLOWED_DOMAINS_V1),
            no_inactive_members_v1: is_v1(NO_INACTIVE_MEMBERS_V1),
            web_services_ip_allowlist_v1: is_v1(WEB_SERVICES_IP_ALLOWLIST_RESTRICTED_V1),
            postgres_storage_autoscaling_v1: is_v1(POSTGRES_STORAGE_AUTOSCALING_V1),
        }
    }

    fn select_rule(self, rule: RuleIdentity) -> RuleIdentity {
        match rule.id {
            id if id == LEAVERS_REMOVED.id && self.leavers_removed_v1 => LEAVERS_REMOVED_V1,
            id if id == ADMIN_COUNT.id && self.admin_count_v1 => ADMIN_COUNT_V1,
            id if id == MEMBERS_LINKED_TO_PEOPLE.id && self.members_linked_to_people_v1 => {
                MEMBERS_LINKED_TO_PEOPLE_V1
            }
            id if id == MEMBERS_ALLOWED_DOMAINS.id && self.members_allowed_domains_v1 => {
                MEMBERS_ALLOWED_DOMAINS_V1
            }
            id if id == NO_INACTIVE_MEMBERS.id && self.no_inactive_members_v1 => {
                NO_INACTIVE_MEMBERS_V1
            }
            id if id == WEB_SERVICES_IP_ALLOWLIST_RESTRICTED.id
                && self.web_services_ip_allowlist_v1 =>
            {
                WEB_SERVICES_IP_ALLOWLIST_RESTRICTED_V1
            }
            id if id == POSTGRES_STORAGE_AUTOSCALING.id && self.postgres_storage_autoscaling_v1 => {
                POSTGRES_STORAGE_AUTOSCALING_V1
            }
            _ => rule,
        }
    }
}

pub(super) fn evaluate_all(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    evaluate_all_with_versions(inputs, started_at, finished_at, EvalVersions::current())
}

pub(super) fn evaluate_all_with_versions(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    versions: EvalVersions,
) -> Vec<CheckResult> {
    let ctx = Context::new(inputs, started_at, finished_at);
    if ctx.inputs.owner_not_found {
        return RULES
            .iter()
            .copied()
            .map(|rule| ctx.owner_not_found_result(versions.select_rule(rule)))
            .collect();
    }
    let results = vec![
        eval_admins_mfa(&ctx),
        eval_all_members_mfa(&ctx),
        eval_leavers_removed(&ctx, versions.leavers_removed_v1),
        eval_workspace_audit_logs_active(&ctx),
        eval_org_audit_logs_active(&ctx),
        eval_admin_count(&ctx, versions.admin_count_v1),
        eval_members_linked_to_people(&ctx, versions.members_linked_to_people_v1),
        eval_members_allowed_domains(&ctx, versions.members_allowed_domains_v1),
        eval_no_inactive_members(&ctx, versions.no_inactive_members_v1),
        eval_postgres_ip_allowlist(&ctx),
        eval_key_value_ip_allowlist(&ctx),
        eval_postgres_pitr(&ctx),
        eval_postgres_supported_version(&ctx),
        eval_production_environments_protected(&ctx),
        eval_log_stream_configured(&ctx),
        eval_environment_network_isolation(&ctx),
        eval_public_services_approved(&ctx),
        eval_custom_domains_verified(&ctx),
        eval_postgres_high_availability(&ctx),
        eval_disks_snapshots_recent(&ctx),
        eval_env_groups_scoped(&ctx),
        eval_key_value_supported_engine(&ctx),
        eval_services_deploy_after_ci(&ctx),
        eval_web_services_ip_allowlist(&ctx, versions.web_services_ip_allowlist_v1),
        eval_custom_domain_subdomain_disabled(&ctx),
        eval_static_sites_hsts(&ctx),
        eval_key_value_persistence(&ctx),
        eval_postgres_storage_autoscaling(&ctx, versions.postgres_storage_autoscaling_v1),
        eval_postgres_credential_rotation(&ctx),
    ];
    super::untested::note(inputs, results)
}

struct Context<'a> {
    inputs: &'a Inputs,
    params: Parameters,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    target: Target,
    scope: Vec<String>,
}

impl<'a> Context<'a> {
    fn new(inputs: &'a Inputs, started_at: DateTime<Utc>, finished_at: DateTime<Utc>) -> Self {
        let finished_at = finished_at.max(started_at);
        let (target_id, target_name) = match &inputs.owner {
            Some(owner) if !owner.id.trim().is_empty() => {
                let id = owner.id.trim().to_owned();
                let name = if owner.name.trim().is_empty() {
                    format!("Render {id}")
                } else {
                    format!("Render {}", owner.name.trim())
                };
                (id, name)
            }
            _ => match inputs
                .expected_owner_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
            {
                Some(expected) => (expected.to_owned(), format!("Render {expected}")),
                None => (TARGET_DEFAULT.to_owned(), "Render".to_owned()),
            },
        };
        let scope = vec![target_id.clone()];
        Self {
            inputs,
            params: inputs.parameters.normalized(),
            started_at,
            finished_at,
            target: Target {
                id: target_id,
                name: target_name,
            },
            scope,
        }
    }

    fn collection(
        &self,
        rule: RuleIdentity,
        coverage: Coverage,
        window_from: Option<DateTime<Utc>>,
    ) -> Collection {
        let window_from = window_from.map(|from| from.min(self.finished_at));
        Collection {
            rule,
            target: self.target.clone(),
            run: CollectionRun {
                requested_scope: self.scope.clone(),
                window_from,
                as_of: self.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    fn facts(&self) -> Facts {
        Facts::new(self.finished_at)
    }

    fn finish(
        &self,
        rule: RuleIdentity,
        coverage: Coverage,
        evaluated: Outcome,
        facts: Facts,
        description: String,
    ) -> CheckResult {
        self.finish_window_with_blocking_settings(
            rule,
            coverage,
            evaluated,
            facts,
            description,
            None,
            &[],
        )
    }

    fn finish_with_blocking_settings(
        &self,
        rule: RuleIdentity,
        coverage: Coverage,
        evaluated: Outcome,
        facts: Facts,
        description: String,
        blocking_settings: &[&str],
    ) -> CheckResult {
        self.finish_window_with_blocking_settings(
            rule,
            coverage,
            evaluated,
            facts,
            description,
            None,
            blocking_settings,
        )
    }

    fn finish_window(
        &self,
        rule: RuleIdentity,
        coverage: Coverage,
        evaluated: Outcome,
        facts: Facts,
        description: String,
        window_from: Option<DateTime<Utc>>,
    ) -> CheckResult {
        self.finish_window_with_blocking_settings(
            rule,
            coverage,
            evaluated,
            facts,
            description,
            window_from,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_window_with_blocking_settings(
        &self,
        rule: RuleIdentity,
        coverage: Coverage,
        evaluated: Outcome,
        mut facts: Facts,
        description: String,
        window_from: Option<DateTime<Utc>>,
        blocking_settings: &[&str],
    ) -> CheckResult {
        if facts.items.is_empty() {
            facts.push("summary", "Summary", description.clone(), SOURCE_API);
        }
        let all_obs: Vec<Observation> = facts.items.iter().map(|(_, obs)| obs.clone()).collect();
        let full = CheckResult::new(
            self.collection(rule, coverage.clone(), window_from),
            evaluated,
            all_obs,
            description.clone(),
        )
        .with_blocking_settings(blocking_settings.iter().copied());
        // Preserve the original observations and receipt summaries even if adding the
        // complete resource list would exceed the portable export limit.
        if portable::fits(MAX_LEN_WORKSPACE_ID, &full) {
            if evaluated == Outcome::Failed && coverage.state() == CoverageState::Complete {
                let resources = facts.failures.map(|items| items.into_iter().collect());
                return portable::without_unfit_resources(
                    MAX_LEN_WORKSPACE_ID,
                    full.with_failing_resources(resources),
                );
            }
            return full;
        }
        // Binary-search largest trimmable prefix (failing rows first, then undecided, then
        // passing) keeping all summary/gap rows and adding one omitted-count observation,
        // matching `connector_contract/google_directory.rs`.
        let mut fixed_indices: Vec<usize> = Vec::new();
        let mut trimmable: Vec<(FactPriority, usize)> = Vec::new();
        for (idx, (priority, _)) in facts.items.iter().enumerate() {
            if *priority == FactPriority::AlwaysKeep {
                fixed_indices.push(idx);
            } else {
                trimmable.push((*priority, idx));
            }
        }
        trimmable.sort_by_key(|&(priority, idx)| (priority, idx));

        let keeping = |kept: usize| -> CheckResult {
            let mut obs: Vec<Observation> = Vec::with_capacity(fixed_indices.len() + kept + 1);
            for &idx in &fixed_indices {
                obs.push(facts.items[idx].1.clone());
            }
            for &(_, idx) in &trimmable[..kept] {
                obs.push(facts.items[idx].1.clone());
            }
            let omitted = &trimmable[kept..];
            if !omitted.is_empty() {
                let failing_omitted = omitted
                    .iter()
                    .filter(|&&(p, _)| p == FactPriority::FailingItem)
                    .count();
                let undecided_omitted = omitted
                    .iter()
                    .filter(|&&(p, _)| p == FactPriority::UndecidedItem)
                    .count();
                let passing_omitted = omitted
                    .iter()
                    .filter(|&&(p, _)| p == FactPriority::PassingItem)
                    .count();
                let mut parts = Vec::new();
                if failing_omitted > 0 {
                    parts.push(format!("{failing_omitted} failing"));
                }
                if undecided_omitted > 0 {
                    parts.push(format!("{undecided_omitted} undecided"));
                }
                if passing_omitted > 0 {
                    parts.push(format!("{passing_omitted} passing"));
                }
                let verb = if omitted.len() == 1 { "is" } else { "are" };
                let mut omitted_key = "observations-not-listed".to_owned();
                let mut suffix: usize = 2;
                while obs.iter().any(|existing| existing.key == omitted_key) {
                    omitted_key = format!("observations-not-listed-{suffix}");
                    suffix = suffix.saturating_add(1);
                }
                obs.push(Observation {
                    key: omitted_key,
                    label: "Not listed".to_owned(),
                    detail: format!(
                        "{} additional observation(s) ({}) {verb} not listed here, so that the record fits in one export.",
                        omitted.len(),
                        parts.join(", ")
                    ),
                    source: SOURCE_API.to_owned(),
                    observed_at: self.finished_at,
                });
            }
            CheckResult::new(
                self.collection(rule, coverage.clone(), window_from),
                evaluated,
                obs,
                description.clone(),
            )
            .with_blocking_settings(blocking_settings.iter().copied())
        };

        let mut fitting = 0usize;
        let mut over = trimmable.len();
        while over.saturating_sub(fitting) > 1 {
            let middle = fitting + (over - fitting) / 2;
            if portable::fits(MAX_LEN_WORKSPACE_ID, &keeping(middle)) {
                fitting = middle;
            } else {
                over = middle;
            }
        }
        keeping(fitting)
    }

    fn owner_not_found_result(&self, rule: RuleIdentity) -> CheckResult {
        let mut facts = self.facts();
        let wanted = self
            .inputs
            .expected_owner_id
            .as_deref()
            .unwrap_or(self.target.id.as_str());
        let error = self
            .inputs
            .owner_error
            .unwrap_or(SourceError::PermissionDenied);
        facts.push(
            "owner-not-found",
            "Configured Render owner not found",
            format!(
                "Configured Render owner `{wanted}` was not returned by GET /v1/owners; collection stopped without falling back to another workspace."
            ),
            "Render GET /v1/owners",
        );
        self.finish(
            rule,
            Coverage::interrupted(false, coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Configured Render workspace `{wanted}` was not found in GET /v1/owners; collection stopped."
            ),
        )
    }

    fn owner(&self) -> Result<&Owner, SourceError> {
        if let Some(error) = self.inputs.owner_error {
            return Err(error);
        }
        self.inputs.owner.as_ref().ok_or(SourceError::Unavailable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FactPriority {
    AlwaysKeep,
    FailingItem,
    UndecidedItem,
    PassingItem,
}

struct Facts {
    observed_at: DateTime<Utc>,
    keys: BTreeSet<String>,
    items: Vec<(FactPriority, Observation)>,
    failures: Option<BTreeSet<FailingResource>>,
}

impl Facts {
    fn new(observed_at: DateTime<Utc>) -> Self {
        Self {
            observed_at,
            keys: BTreeSet::new(),
            items: Vec::new(),
            failures: Some(BTreeSet::new()),
        }
    }

    fn push_with(
        &mut self,
        priority: FactPriority,
        key: impl AsRef<str>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        let base = key.as_ref().trim();
        let base = if base.is_empty() { "fact" } else { base };
        let mut unique = base.to_owned();
        let mut suffix: usize = 2;
        while !self.keys.insert(unique.clone()) {
            unique = format!("{base}-{suffix}");
            suffix = suffix.saturating_add(1);
        }
        let label = non_empty(label.into(), "Observation");
        let detail = non_empty(detail.into(), "Recorded by collector.");
        let source = non_empty(source.into(), SOURCE_API);
        self.items.push((
            priority,
            Observation {
                key: unique,
                label,
                detail,
                source,
                observed_at: self.observed_at,
            },
        ));
    }

    fn push(
        &mut self,
        key: impl AsRef<str>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.push_with(FactPriority::AlwaysKeep, key, label, detail, source);
    }

    // Matched by the original Render ID, never an observation key (which can be shortened or
    // disambiguated) or a database username, and named as the fact names it. One bad ID voids
    // the list.
    fn record_failure(&mut self, kind: &str, id: &str, name: Option<&str>) {
        let Some(resources) = &mut self.failures else {
            return;
        };
        if id.is_empty()
            || kind.len() + 1 + id.len() > 256
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            self.failures = None;
            return;
        }
        resources.insert(FailingResource::named_or_id(
            format!("{kind}/{id}"),
            name,
            id,
        ));
        if resources.len() > FAILING_RESOURCES_MAX {
            self.failures = None;
        }
    }

    fn push_fail(
        &mut self,
        (kind, id, name): (&str, &str, Option<&str>),
        key: impl AsRef<str>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.record_failure(kind, id, name);
        self.push_with(FactPriority::FailingItem, key, label, detail, source);
    }

    fn push_undecided(
        &mut self,
        key: impl AsRef<str>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.failures = None;
        self.push_with(FactPriority::UndecidedItem, key, label, detail, source);
    }

    fn push_pass(
        &mut self,
        key: impl AsRef<str>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.push_with(FactPriority::PassingItem, key, label, detail, source);
    }

    fn gap(&mut self, key: &str, scope_name: &str, error: SourceError, source: &str) {
        self.push(key, "Evidence gap", error_detail(error, scope_name), source);
    }

    fn item_gap(&mut self, key: &str, scope_name: &str, error: SourceError, source: &str) {
        self.push_undecided(key, "Evidence gap", error_detail(error, scope_name), source);
    }
}

fn days_delta(days: u32) -> Option<TimeDelta> {
    TimeDelta::try_days(i64::from(days))
}

fn hours_delta(hours: u32) -> Option<TimeDelta> {
    TimeDelta::try_hours(i64::from(hours))
}

fn elapsed_at_least(start: DateTime<Utc>, end: DateTime<Utc>, delta: TimeDelta) -> bool {
    start
        .checked_add_signed(delta)
        .is_some_and(|threshold| end >= threshold)
}

fn elapsed_less_than(start: DateTime<Utc>, end: DateTime<Utc>, delta: TimeDelta) -> bool {
    start
        .checked_add_signed(delta)
        .is_none_or(|threshold| end < threshold)
}

fn elapsed_greater_than(start: DateTime<Utc>, end: DateTime<Utc>, delta: TimeDelta) -> bool {
    start
        .checked_add_signed(delta)
        .is_some_and(|threshold| end > threshold)
}

fn elapsed_within(start: DateTime<Utc>, end: DateTime<Utc>, delta: TimeDelta) -> bool {
    start
        .checked_add_signed(delta)
        .is_none_or(|threshold| end <= threshold)
}

fn non_empty(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_owned()
    } else {
        value
    }
}

fn error_detail(error: SourceError, scope_name: &str) -> String {
    match error {
        SourceError::Authentication => {
            "Render rejected the API key (HTTP 401). Confirm the key is valid and active."
                .to_owned()
        }
        SourceError::PermissionDenied => format!(
            "Render denied access (HTTP 403 insufficient_token_scope or role restriction). Grant `{scope_name}` on the scoped API key."
        ),
        SourceError::PlanNotIncluded => {
            "This capability is not included in the current Render plan tier (out of licence)."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Render rate-limited requests (HTTP 429) before collection completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "Cursor pagination did not complete; partial results cannot pass a check.".to_owned()
        }
        SourceError::Unavailable => {
            "Render API endpoint was unavailable during collection.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Render returned an unexpected response format that could not be trusted.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Render returned a response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

fn is_active_member(member: &TeamMember) -> bool {
    member
        .status
        .as_deref()
        .is_some_and(|status| status.eq_ignore_ascii_case("active"))
}

fn is_inactive_member(member: &TeamMember) -> bool {
    member
        .status
        .as_deref()
        .is_some_and(|status| status.eq_ignore_ascii_case("inactive"))
}

fn is_unknown_member_status(member: &TeamMember) -> bool {
    !is_active_member(member) && !is_inactive_member(member)
}

fn is_admin_member(member: &TeamMember) -> bool {
    member.workspace_role.eq_ignore_ascii_case("ADMIN")
}

fn is_personal_workspace(owner: &Owner) -> bool {
    owner.owner_type.eq_ignore_ascii_case("user")
}

fn is_team_workspace(owner: &Owner) -> bool {
    owner.owner_type.eq_ignore_ascii_case("team")
}

fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u8)> {
    let trimmed = raw.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    (prefix <= 32).then_some((u32::from(ip), prefix))
}

fn parse_ipv6_cidr(raw: &str) -> Option<(u128, u8)> {
    let trimmed = raw.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/')?;
    let ip: Ipv6Addr = ip_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    (prefix <= 128).then_some((u128::from(ip), prefix))
}

/// Historical `@1` unrestricted CIDR predicate (IPv4 `/0` only), preserved for `@1` rules
/// (`render-postgres-ip-allowlist-restricted@1`, `render-key-value-ip-allowlist-restricted@1`,
/// and `@1` replay of `render-web-services-ip-allowlist-restricted@1`).
fn is_unrestricted_cidr_v1(raw: &str) -> bool {
    match parse_ipv4_cidr(raw) {
        Some((_, prefix)) => prefix == 0,
        None => raw.trim() == "0.0.0.0/0",
    }
}

/// `@2` unrestricted CIDR predicate matching both IPv4 `/0` and IPv6 `::/0`.
fn is_unrestricted_cidr_v2(raw: &str) -> bool {
    if let Some((_, prefix)) = parse_ipv4_cidr(raw) {
        return prefix == 0;
    }
    if let Some((_, prefix)) = parse_ipv6_cidr(raw) {
        return prefix == 0;
    }
    let trimmed = raw.trim();
    trimmed == "0.0.0.0/0" || trimmed == "::/0"
}

fn is_valid_cidr(raw: &str) -> bool {
    parse_ipv4_cidr(raw).is_some() || parse_ipv6_cidr(raw).is_some()
}

fn parse_major_version(raw: &str) -> Option<u32> {
    let mut digits = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if !digits.is_empty() {
            break;
        }
    }
    digits.parse::<u32>().ok()
}

fn parse_hsts_max_age(header_value: &str) -> Option<u64> {
    for directive in header_value.split(';') {
        let trimmed = directive.trim();
        if let Some((name, val)) = trimmed.split_once('=')
            && name.trim().eq_ignore_ascii_case("max-age")
        {
            let cleaned = val.trim().trim_matches('"').trim();
            if let Ok(seconds) = cleaned.parse::<u64>() {
                return Some(seconds);
            }
        }
    }
    None
}

/// Returns `Some(true)` if the Render Postgres plan and major version support High Availability
/// (`>= 1 CPU` or legacy `pro`/`pro_plus`, AND PostgreSQL `>= 13`), `Some(false)` if known
/// ineligible, and `None` when eligibility cannot be confirmed (such as `"custom"`).
fn postgres_ha_eligible(plan: Option<&str>, version: Option<&str>) -> Option<bool> {
    let major = version.and_then(parse_major_version);
    if major.is_some_and(|v| v < 13) {
        return Some(false);
    }
    let normalized = plan?.trim().to_ascii_lowercase().replace('-', "_");
    if normalized.is_empty() {
        return None;
    }
    if matches!(
        normalized.as_str(),
        "free" | "0.1c_256mb" | "basic_256mb" | "0.5c_1g" | "basic_1gb" | "starter" | "standard"
    ) {
        return Some(false);
    }
    if normalized == "custom" {
        return None;
    }
    let plan_ok = matches!(normalized.as_str(), "basic_4gb" | "pro" | "pro_plus")
        || normalized.starts_with("pro_")
        || normalized.starts_with("accelerated_")
        || normalized
            .split_once("c_")
            .and_then(|(cpu_part, _)| cpu_part.parse::<f64>().ok())
            .is_some_and(|cpus| cpus >= 1.0);
    if !plan_ok {
        return None;
    }
    major.map(|v| v >= 13)
}

/// Returns `Some(true)` if the Render Postgres plan is a flexible paid compute plan supporting
/// storage autoscaling, `Some(false)` for Free or legacy fixed-storage plans, and `None` when
/// unconfirmed (such as `"custom"`).
fn postgres_autoscaling_eligible(plan: Option<&str>) -> Option<bool> {
    let normalized = plan?.trim().to_ascii_lowercase().replace('-', "_");
    if normalized.is_empty() {
        return None;
    }
    if matches!(
        normalized.as_str(),
        "free" | "starter" | "standard" | "pro" | "pro_plus"
    ) {
        return Some(false);
    }
    if normalized == "custom" {
        return None;
    }
    if normalized.starts_with("basic_")
        || normalized.starts_with("pro_")
        || normalized.starts_with("accelerated_")
    {
        return Some(true);
    }
    if let Some((cpu_part, _)) = normalized.split_once("c_")
        && cpu_part.parse::<f64>().is_ok()
    {
        return Some(true);
    }
    None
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

fn hr_incomplete_detail(roster: &crate::hr_roster::Roster, provider: Option<Provider>) -> String {
    match provider {
        Some(provider) => crate::hr_roster::incomplete_roster_detail(&crate::hr_roster::Recorded {
            provider,
            roster: roster.clone(),
        }),
        None => format!(
            "The latest HR people roster from {} was read only in part.",
            hr_roster_source_label(roster, None)
        ),
    }
}

fn check_cidr_list(
    entries: &[super::CidrEntry],
    min_prefix: Option<u8>,
    approved_cidrs: Option<&[String]>,
) -> Vec<String> {
    let mut bad = Vec::new();
    for entry in entries {
        let trimmed = entry.cidr_block.trim();
        let parsed = parse_ipv4_cidr(trimmed);
        let too_broad = is_unrestricted_cidr_v1(trimmed)
            || min_prefix.is_some_and(|min| parsed.is_none_or(|(_, p)| p < min));
        let unapproved = approved_cidrs.is_some_and(|approved| {
            !approved
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
        });
        if too_broad || unapproved {
            bad.push(trimmed.to_owned());
        }
    }
    bad
}

// =============================================================================
// Rule 1: render-admins-mfa
// =============================================================================
fn eval_admins_mfa(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                ADMINS_MFA,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                format!(
                    "Could not read Render workspace metadata for {}.",
                    ctx.target.name
                ),
            );
        }
    };
    if is_personal_workspace(owner) {
        return match owner.two_factor_auth_enabled {
            Some(true) => {
                facts.push(
                    "owner-mfa",
                    "Workspace owner MFA",
                    format!(
                        "Personal workspace {} ({}) has twoFactorAuthEnabled: true.",
                        owner.name, owner.id
                    ),
                    "Render GET /v1/owners",
                );
                ctx.finish(
                    ADMINS_MFA,
                    Coverage::complete(),
                    Outcome::Passed,
                    facts,
                    format!("Personal Render workspace {} has MFA enabled.", owner.name),
                )
            }
            Some(false) => {
                facts.record_failure("member", &owner.id, Some(&owner.name));
                facts.push(
                    "owner-mfa",
                    "Workspace owner MFA disabled",
                    format!(
                        "Personal workspace {} ({}) has twoFactorAuthEnabled: false.",
                        owner.name, owner.id
                    ),
                    "Render GET /v1/owners",
                );
                ctx.finish(
                    ADMINS_MFA,
                    Coverage::complete(),
                    Outcome::Failed,
                    facts,
                    format!(
                        "Personal Render workspace {} does not have MFA enabled.",
                        owner.name
                    ),
                )
            }
            None => {
                facts.push(
                    "owner-mfa-missing",
                    "Evidence gap",
                    "Personal workspace owner did not report twoFactorAuthEnabled.".to_owned(),
                    "Render GET /v1/owners",
                );
                ctx.finish(
                    ADMINS_MFA,
                    Coverage::interrupted(true, CoverageReason::NotStated),
                    Outcome::InsufficientEvidence,
                    facts,
                    format!(
                        "MFA status was absent for personal workspace {}.",
                        owner.name
                    ),
                )
            }
        };
    }
    if !is_team_workspace(owner) {
        facts.push(
            "owner-type-unknown",
            "Evidence gap",
            format!("Unrecognised workspace owner type `{}`.", owner.owner_type),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            ADMINS_MFA,
            Coverage::interrupted(true, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("Unrecognised workspace type for {}.", owner.name),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            ADMINS_MFA,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!("Could not read workspace members for {}.", owner.name),
        );
    }
    let active_admins: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_active_member(member) && is_admin_member(member))
        .collect();
    let unknown_status_admins: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_unknown_member_status(member) && is_admin_member(member))
        .collect();
    if ctx.inputs.members.is_empty()
        || (active_admins.is_empty() && unknown_status_admins.is_empty())
    {
        facts.push(
            "no-active-admins",
            "Evidence gap",
            "Workspace member list is empty or contains no active ADMIN member.".to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            ADMINS_MFA,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("No active ADMIN members were found in {}.", owner.name),
        );
    }
    let mut coverage = Coverage::complete();
    let mut without_mfa: usize = 0;
    let mut unknown_mfa: usize = 0;
    let mut unknown_status: usize = 0;
    for admin in &unknown_status_admins {
        unknown_status = unknown_status.saturating_add(1);
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push_undecided(
            format!("admin-{}", admin.user_id),
            "ADMIN member status absent or unknown",
            format!(
                "{} ({}) holds ADMIN with absent or unknown status ({:?}).",
                admin.name, admin.email, admin.status
            ),
            "Render GET /v1/owners/{ownerId}/members",
        );
    }
    for admin in &active_admins {
        match admin.mfa_enabled {
            Some(true) => facts.push_pass(
                format!("admin-{}", admin.user_id),
                "Active ADMIN with MFA",
                format!("{} ({}) has mfaEnabled: true.", admin.name, admin.email),
                "Render GET /v1/owners/{ownerId}/members",
            ),
            Some(false) => {
                without_mfa = without_mfa.saturating_add(1);
                facts.push_fail(
                    ("member", &admin.user_id, Some(&admin.email)),
                    format!("admin-{}", admin.user_id),
                    "Active ADMIN without MFA",
                    format!("{} ({}) has mfaEnabled: false.", admin.name, admin.email),
                    "Render GET /v1/owners/{ownerId}/members",
                );
            }
            None => {
                unknown_mfa = unknown_mfa.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("admin-{}", admin.user_id),
                    "Active ADMIN MFA absent",
                    format!("{} ({}) omitted mfaEnabled.", admin.name, admin.email),
                    "Render GET /v1/owners/{ownerId}/members",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Admin MFA summary",
        format!(
            "Checked {} active ADMIN members in {}: {} without MFA, {} with MFA status absent, {} ADMIN with unknown status.",
            active_admins.len(),
            owner.name,
            without_mfa,
            unknown_mfa,
            unknown_status
        ),
        "Render GET /v1/owners/{ownerId}/members",
    );
    let outcome = if without_mfa > 0 {
        Outcome::Failed
    } else if unknown_mfa > 0 || unknown_status > 0 || active_admins.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        ADMINS_MFA,
        coverage,
        outcome,
        facts,
        format!(
            "Checked MFA for {} active ADMIN members in Render workspace {} ({without_mfa} without MFA).",
            active_admins.len(),
            owner.name
        ),
    )
}

// =============================================================================
// Rule 2: render-all-members-mfa
// =============================================================================
fn eval_all_members_mfa(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                ALL_MEMBERS_MFA,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                format!(
                    "Could not read Render workspace metadata for {}.",
                    ctx.target.name
                ),
            );
        }
    };
    if is_personal_workspace(owner) {
        return match owner.two_factor_auth_enabled {
            Some(true) => {
                facts.push(
                    "owner-mfa",
                    "Workspace owner MFA",
                    format!(
                        "Personal workspace {} has twoFactorAuthEnabled: true.",
                        owner.name
                    ),
                    "Render GET /v1/owners",
                );
                ctx.finish(
                    ALL_MEMBERS_MFA,
                    Coverage::complete(),
                    Outcome::Passed,
                    facts,
                    format!("Personal Render workspace {} has MFA enabled.", owner.name),
                )
            }
            Some(false) => {
                facts.record_failure("member", &owner.id, Some(&owner.name));
                facts.push(
                    "owner-mfa",
                    "Workspace owner MFA disabled",
                    format!(
                        "Personal workspace {} has twoFactorAuthEnabled: false.",
                        owner.name
                    ),
                    "Render GET /v1/owners",
                );
                ctx.finish(
                    ALL_MEMBERS_MFA,
                    Coverage::complete(),
                    Outcome::Failed,
                    facts,
                    format!(
                        "Personal Render workspace {} does not have MFA enabled.",
                        owner.name
                    ),
                )
            }
            None => {
                facts.push(
                    "owner-mfa-missing",
                    "Evidence gap",
                    "Personal workspace owner omitted twoFactorAuthEnabled.".to_owned(),
                    "Render GET /v1/owners",
                );
                ctx.finish(
                    ALL_MEMBERS_MFA,
                    Coverage::interrupted(true, CoverageReason::NotStated),
                    Outcome::InsufficientEvidence,
                    facts,
                    format!(
                        "MFA status was absent for personal workspace {}.",
                        owner.name
                    ),
                )
            }
        };
    }
    if !is_team_workspace(owner) {
        facts.push(
            "owner-type-unknown",
            "Evidence gap",
            format!("Unrecognised workspace owner type `{}`.", owner.owner_type),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            ALL_MEMBERS_MFA,
            Coverage::interrupted(true, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("Unrecognised workspace type for {}.", owner.name),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            ALL_MEMBERS_MFA,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!("Could not read workspace members for {}.", owner.name),
        );
    }
    let active: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_active_member(member))
        .collect();
    let unknown_status_members: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_unknown_member_status(member))
        .collect();
    if active.is_empty() && unknown_status_members.is_empty() {
        facts.push(
            "no-active-members",
            "Evidence gap",
            "Workspace member list returned no active members.".to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            ALL_MEMBERS_MFA,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("No active members were returned for {}.", owner.name),
        );
    }
    let mut coverage = Coverage::complete();
    let mut without_mfa: usize = 0;
    let mut unknown_mfa: usize = 0;
    let mut unknown_status: usize = 0;
    for member in &unknown_status_members {
        unknown_status = unknown_status.saturating_add(1);
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push_undecided(
            format!("member-{}", member.user_id),
            "Member status absent or unknown",
            format!(
                "{} ({}, {}) has absent or unknown status ({:?}).",
                member.name, member.email, member.workspace_role, member.status
            ),
            "Render GET /v1/owners/{ownerId}/members",
        );
    }
    for member in &active {
        match member.mfa_enabled {
            Some(true) => facts.push_pass(
                format!("member-{}", member.user_id),
                "Active member with MFA",
                format!(
                    "{} ({}, {}) has mfaEnabled: true.",
                    member.name, member.email, member.workspace_role
                ),
                "Render GET /v1/owners/{ownerId}/members",
            ),
            Some(false) => {
                without_mfa = without_mfa.saturating_add(1);
                facts.push_fail(
                    ("member", &member.user_id, Some(&member.email)),
                    format!("member-{}", member.user_id),
                    "Active member without MFA",
                    format!(
                        "{} ({}, {}) has mfaEnabled: false.",
                        member.name, member.email, member.workspace_role
                    ),
                    "Render GET /v1/owners/{ownerId}/members",
                );
            }
            None => {
                unknown_mfa = unknown_mfa.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("member-{}", member.user_id),
                    "Active member MFA absent",
                    format!("{} ({}) omitted mfaEnabled.", member.name, member.email),
                    "Render GET /v1/owners/{ownerId}/members",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Member MFA summary",
        format!(
            "Checked {} active members in {}: {} without MFA, {} with MFA status absent, {} with unknown status.",
            active.len(),
            owner.name,
            without_mfa,
            unknown_mfa,
            unknown_status
        ),
        "Render GET /v1/owners/{ownerId}/members",
    );
    let outcome = if without_mfa > 0 {
        Outcome::Failed
    } else if unknown_mfa > 0 || unknown_status > 0 || active.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        ALL_MEMBERS_MFA,
        coverage,
        outcome,
        facts,
        format!(
            "Checked MFA for {} active members in Render workspace {} ({without_mfa} without MFA).",
            active.len(),
            owner.name
        ),
    )
}

// =============================================================================
// Rule 3: render-leavers-removed
// =============================================================================
fn leaver_due(end: NaiveDate, grace_days: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace_days)))
        .is_some_and(|last| last < today)
}

fn eval_leavers_removed(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        LEAVERS_REMOVED_V1
    } else {
        LEAVERS_REMOVED
    };
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                rule,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                "Could not read Render workspace metadata for leaver verification.".to_owned(),
            );
        }
    };
    if v1 {
        if is_personal_workspace(owner) {
            facts.push(
                "plan-gate",
                "Single-user Hobby workspace",
                "Multi-member Render workspaces require a Pro, Scale, or Enterprise plan; single-user Hobby workspaces cannot be evaluated against a team roster.".to_owned(),
                "Render GET /v1/owners",
            );
            return ctx.finish(
                rule,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                format!("Workspace {} is a single-user Hobby workspace.", owner.name),
            );
        }
    } else if ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
    {
        facts.push(
            "plan-gate",
            "Hobby or personal single-member workspace",
            format!(
                "Multi-member Render workspaces require a Pro, Scale, or Enterprise plan; Hobby and personal workspaces cannot add team members (plan: {}, owner type: {}).",
                ctx.inputs.plan.label(),
                owner.owner_type
            ),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Workspace {} is a single-member Hobby or personal workspace (plan: {}).",
                owner.name,
                ctx.inputs.plan.label()
            ),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!("Could not read Render members for {}.", owner.name),
        );
    }
    if ctx.inputs.members.is_empty() {
        facts.push(
            "empty-members",
            "Evidence gap",
            "Render workspace member list was empty; leaver absence cannot be confirmed."
                .to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("Render workspace {} returned no members.", owner.name),
        );
    }
    if !ctx.inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&ctx.inputs.hr_roster_conflicts);
        facts.push(
            "hr-roster-gap",
            "Evidence gap",
            detail.clone(),
            "Open Compliance HR roster",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Outcome::InsufficientEvidence,
            facts,
            detail,
        );
    }
    let Some(roster) = ctx.inputs.hr_roster.as_ref().filter(|r| r.complete) else {
        let detail = match &ctx.inputs.hr_roster {
            None => "This workspace has no people list. Choose a source of people under People, Source, and run this check again.".to_owned(),
            Some(partial) if !partial.sources.is_empty() => {
                hr_incomplete_detail(partial, ctx.inputs.hr_roster_provider)
            }
            Some(partial) => format!(
                "The latest HR people roster from {} was read only in part.",
                hr_roster_source_label(partial, ctx.inputs.hr_roster_provider)
            ),
        };
        facts.push(
            "hr-roster-gap",
            "Evidence gap",
            detail,
            "Open Compliance HR roster",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(
                    ctx.inputs.hr_roster.is_some(),
                ),
            ),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "No complete HR roster is available to judge Render leavers in {}.",
                owner.name
            ),
        );
    };
    let Some(grace_days) = ctx.params.leaver_grace_days else {
        facts.push(
            "grace-days-unset",
            "Parameter not set",
            "leaverGraceDays is not configured, so leaver offboarding timing cannot be judged."
                .to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "leaverGraceDays is unset for Render workspace {}.",
                owner.name
            ),
            &["Leaver grace days"],
        );
    };
    let is_multi_hr = !roster.sources.is_empty();
    let source = hr_roster_source_label(roster, ctx.inputs.hr_roster_provider);
    let mut accounts_by_email: BTreeMap<String, Vec<&TeamMember>> = BTreeMap::new();
    let mut members_without_email: usize = 0;
    for member in &ctx.inputs.members {
        let normalized = member.email.trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            accounts_by_email
                .entry(normalized)
                .or_default()
                .push(member);
        } else if !v1 && !is_inactive_member(member) {
            members_without_email = members_without_email.saturating_add(1);
        }
    }
    let mut holders: BTreeMap<&str, usize> = BTreeMap::new();
    for person in &roster.people {
        if let Some(email) = person.key(MatchKey::WorkEmail)
            && let Some([member]) = accounts_by_email.get(&email).map(Vec::as_slice)
        {
            let count = holders.entry(member.user_id.as_str()).or_default();
            *count = count.saturating_add(1);
        }
    }
    let today = ctx.finished_at.date_naive();
    let conflicts = roster.conflicts.len();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = conflicts;
    let mut passed: usize = 0;
    let mut not_due: usize = 0;
    let mut total_leavers: usize = 0;
    for person in roster
        .people
        .iter()
        .filter(|p| p.status == HrStatus::Leaver)
    {
        total_leavers = total_leavers.saturating_add(1);
        let person_source = hr_person_source_label(person, ctx.inputs.hr_roster_provider);
        let member_source = if is_multi_hr {
            format!("Render GET /v1/owners/{{ownerId}}/members; {person_source} people roster")
        } else {
            "Render GET /v1/owners/{ownerId}/members".to_owned()
        };
        let Some(email) = person.key(MatchKey::WorkEmail) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
            let detail = if is_multi_hr {
                format!(
                    "Roster person {} ({person_source}) has status Leaver without a work email.",
                    person.id
                )
            } else {
                format!(
                    "Roster person {} has status Leaver without a work email.",
                    person.id
                )
            };
            facts.push_undecided(
                leaver_key(1, &person.id),
                "Undecided leaver (no work email)",
                detail,
                format!("{person_source} people roster"),
            );
            continue;
        };
        let matched = accounts_by_email
            .get(&email)
            .map(Vec::as_slice)
            .unwrap_or_default();
        match matched {
            [] if members_without_email > 0 => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                let from = if is_multi_hr {
                    format!(" (from {person_source})")
                } else {
                    String::new()
                };
                facts.push_undecided(
                    leaver_key(1, &person.id),
                    "Undecided leaver (member without email)",
                    format!(
                        "{email}{from} matches no Render member, but members that are not inactive came without an email address: {members_without_email}. Removal cannot be confirmed."
                    ),
                    member_source,
                );
            }
            [] => {
                passed = passed.saturating_add(1);
                let detail = if is_multi_hr {
                    format!(
                        "{email} (from {person_source}) has no Render workspace membership (NoAccount)."
                    )
                } else {
                    format!("{email} has no Render workspace membership (NoAccount).")
                };
                facts.push_pass(
                    leaver_key(3, &person.id),
                    "Leaver removed",
                    detail,
                    format!("{person_source} people roster"),
                );
            }
            [member] if is_inactive_member(member) => {
                passed = passed.saturating_add(1);
                let detail = if is_multi_hr {
                    format!(
                        "{email} (from {person_source}) matches Render member {} with status inactive (Inactive).",
                        member.user_id
                    )
                } else {
                    format!(
                        "{email} matches Render member {} with status inactive (Inactive).",
                        member.user_id
                    )
                };
                facts.push_pass(
                    leaver_key(3, &person.id),
                    "Leaver inactive",
                    detail,
                    member_source,
                );
            }
            [member] if !is_active_member(member) => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                let detail = if is_multi_hr {
                    format!(
                        "{email} (from {person_source}) matches Render member {} with absent or unknown status.",
                        member.user_id
                    )
                } else {
                    format!(
                        "{email} matches Render member {} with absent or unknown status.",
                        member.user_id
                    )
                };
                facts.push_undecided(
                    leaver_key(1, &person.id),
                    "Undecided leaver (unknown status)",
                    detail,
                    member_source,
                );
            }
            [member] if holders.get(member.user_id.as_str()).copied().unwrap_or(0) > 1 => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
                let detail = if is_multi_hr {
                    format!(
                        "Multiple HR roster entries reach Render member {} ({email}, from {person_source}).",
                        member.user_id
                    )
                } else {
                    format!(
                        "Multiple HR roster entries reach Render member {} ({email}).",
                        member.user_id
                    )
                };
                facts.push_undecided(
                    leaver_key(1, &person.id),
                    "Undecided leaver (ambiguous)",
                    detail,
                    member_source,
                );
            }
            [member] => match person.end_date {
                None => {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
                    let detail = if is_multi_hr {
                        format!(
                            "{email} (from {person_source}) is still active in Render ({}, {}) and has no HR end_date.",
                            member.user_id, member.workspace_role
                        )
                    } else {
                        format!(
                            "{email} is still active in Render ({}, {}) and has no HR end_date.",
                            member.user_id, member.workspace_role
                        )
                    };
                    facts.push_undecided(
                        leaver_key(1, &person.id),
                        "Undecided leaver (no end date)",
                        detail,
                        format!("{person_source} people roster"),
                    );
                }
                Some(end_date) if leaver_due(end_date, grace_days, today) => {
                    failed = failed.saturating_add(1);
                    let detail = if is_multi_hr {
                        format!(
                            "{email} (from {person_source}) left on {end_date} and remains active in Render ({}, {}) past {grace_days} grace days (ActiveAfterGrace).",
                            member.user_id, member.workspace_role
                        )
                    } else {
                        format!(
                            "{email} left on {end_date} and remains active in Render ({}, {}) past {grace_days} grace days (ActiveAfterGrace).",
                            member.user_id, member.workspace_role
                        )
                    };
                    facts.push_fail(
                        ("member", &member.user_id, Some(&member.email)),
                        leaver_key(0, &person.id),
                        "Leaver still active after grace",
                        detail,
                        member_source,
                    );
                }
                Some(end_date) => {
                    not_due = not_due.saturating_add(1);
                    let detail = if is_multi_hr {
                        format!(
                            "{email} (from {person_source}) left on {end_date}; end_date + {grace_days} days has not passed yet (NotDue)."
                        )
                    } else {
                        format!(
                            "{email} left on {end_date}; end_date + {grace_days} days has not passed yet (NotDue)."
                        )
                    };
                    facts.push_pass(
                        leaver_key(2, &person.id),
                        "Leaver not due yet",
                        detail,
                        member_source,
                    );
                }
            },
            _ => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
                let detail = if is_multi_hr {
                    format!(
                        "Multiple Render members share email {email} (from {person_source}; Ambiguous)."
                    )
                } else {
                    format!("Multiple Render members share email {email} (Ambiguous).")
                };
                facts.push_undecided(
                    leaver_key(1, &person.id),
                    "Undecided leaver (duplicate email)",
                    detail,
                    member_source,
                );
            }
        }
    }
    for obs in crate::hr_roster::conflict_observations(&roster.conflicts, ctx.finished_at) {
        facts.push_undecided(obs.key, obs.label, obs.detail, obs.source);
    }
    let summary_detail = if conflicts == 0 {
        format!(
            "Checked {total_leavers} HR leavers from {source} (grace {grace_days}d): {passed} removed/inactive, {failed} active past grace, {not_due} not due, {undecided} undecided."
        )
    } else {
        format!(
            "Checked {total_leavers} HR leavers from {source} (grace {grace_days}d): {passed} removed/inactive, {failed} active past grace, {not_due} not due, {undecided} undecided ({conflicts} conflicting HR record(s))."
        )
    };
    facts.push(
        "summary",
        "Leaver summary",
        summary_detail,
        format!("{source} people roster and Render GET /v1/owners/{{ownerId}}/members"),
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else if passed > 0 {
        Outcome::Passed
    } else {
        Outcome::NotApplicable
    };
    ctx.finish(
        rule,
        coverage,
        outcome,
        facts,
        format!(
            "Checked {total_leavers} HR leavers against Render workspace {} ({failed} active past grace, {undecided} undecided).",
            owner.name
        ),
    )
}

// =============================================================================
// Rule 4: render-workspace-audit-logs-active
// =============================================================================
fn eval_workspace_audit_logs_active(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
        || ctx.inputs.workspace_audit_logs_error == Some(SourceError::PlanNotIncluded)
    {
        facts.push(
            "plan-gate",
            "Plan tier does not include workspace audit logs",
            format!(
                "Workspace audit logs require a Render Pro, Scale, or Enterprise plan (current plan: {}).",
                ctx.inputs.plan.label()
            ),
            "Render GET /v1/owners/{ownerId}/audit-logs",
        );
        return ctx.finish(
            WORKSPACE_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            "Workspace audit logs require a Render Pro, Scale, or Enterprise plan.".to_owned(),
        );
    }
    if let Some(error) = ctx.inputs.workspace_audit_logs_error {
        facts.gap(
            "audit-logs-error",
            SCOPE_AUDIT_LOGS_READ,
            error,
            "Render GET /v1/owners/{ownerId}/audit-logs",
        );
        return ctx.finish(
            WORKSPACE_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Could not read Render workspace audit logs for {}.",
                ctx.target.name
            ),
        );
    }
    let Some(lookback_days) = ctx.params.audit_log_lookback_days else {
        facts.push(
            "lookback-unset",
            "Parameter not set",
            "auditLogLookbackDays is not configured; set a value between 1 and 90 days.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            WORKSPACE_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "auditLogLookbackDays is not configured for workspace audit log verification."
                .to_owned(),
            &["Workspace audit log lookback window"],
        );
    };
    if lookback_days == 0 || lookback_days > RENDER_AUDIT_LOG_MAX_RETENTION_DAYS {
        facts.push(
            "lookback-invalid",
            "Lookback outside Render retention",
            format!(
                "auditLogLookbackDays ({lookback_days}) must be between 1 and {RENDER_AUDIT_LOG_MAX_RETENTION_DAYS} days (Render guarantees >= 90 days retention)."
            ),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            WORKSPACE_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "auditLogLookbackDays ({lookback_days}) is outside Render's 1..={RENDER_AUDIT_LOG_MAX_RETENTION_DAYS} day retention window."
            ),
            &["Workspace audit log lookback window"],
        );
    }
    let Some(window) = &ctx.inputs.workspace_audit_logs else {
        facts.push(
            "audit-logs-missing",
            "Evidence gap",
            "Workspace audit logs were not collected during this run.".to_owned(),
            "Render GET /v1/owners/{ownerId}/audit-logs",
        );
        return ctx.finish(
            WORKSPACE_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Workspace audit logs were not collected for {}.",
                ctx.target.name
            ),
        );
    };
    let count = window.events.len();
    let oldest = window.events.iter().map(|e| e.timestamp).min();
    let newest = window.events.iter().map(|e| e.timestamp).max();
    let event_types: BTreeSet<&str> = window.events.iter().map(|e| e.event.as_str()).collect();
    let count_phrase = if window.sampled {
        format!("at least {count} events (newest-first sample)")
    } else {
        format!("{count} events")
    };
    facts.push(
        "audit-log-summary",
        "Workspace audit log window",
        format!(
            "Queried {} to {} ({lookback_days}d window; Render guarantees >= 90d retention): {count_phrase}, {} distinct event types (oldest: {:?}, newest: {:?}).",
            window.start_time.to_rfc3339(),
            window.end_time.to_rfc3339(),
            event_types.len(),
            oldest.map(|t| t.to_rfc3339()),
            newest.map(|t| t.to_rfc3339()),
        ),
        "Render GET /v1/owners/{ownerId}/audit-logs",
    );
    let outcome = if count > 0 {
        Outcome::Passed
    } else {
        Outcome::Failed
    };
    ctx.finish_window(
        WORKSPACE_AUDIT_LOGS_ACTIVE,
        Coverage::complete(),
        outcome,
        facts,
        format!(
            "Observed {count_phrase} in Render workspace audit logs over the last {lookback_days} days in {}.",
            ctx.target.name
        ),
        Some(window.start_time),
    )
}

// =============================================================================
// Rule 5: render-org-audit-logs-active
// =============================================================================
fn eval_org_audit_logs_active(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if matches!(ctx.inputs.plan, Plan::Hobby | Plan::Pro)
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
        || ctx.inputs.org_audit_logs_error == Some(SourceError::PlanNotIncluded)
    {
        facts.push(
            "plan-gate",
            "Plan tier does not include organization audit logs",
            format!(
                "Organization audit logs require a Render Scale or Enterprise plan (current plan: {}).",
                ctx.inputs.plan.label()
            ),
            "Render GET /v1/organizations/{orgId}/audit-logs",
        );
        return ctx.finish(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            "Organization audit logs require a Render Scale or Enterprise plan.".to_owned(),
        );
    }
    let unconfigured_reason = if ctx.inputs.plan == Plan::Unknown {
        CoverageReason::OutOfLicence
    } else {
        CoverageReason::MissingPermission
    };
    let Some(org_id) = ctx
        .inputs
        .org_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    else {
        facts.push(
            "org-unconfigured",
            "Organization audit logs not configured",
            format!(
                "Configure OPEN_COMPLIANCE_RENDER_ORG_ID and a read-only `{SCOPE_ORG_AUDIT_KEY}` on Scale or Enterprise to inspect organization audit logs."
            ),
            "Open Compliance Render connection",
        );
        return ctx.finish(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, unconfigured_reason),
            Outcome::InsufficientEvidence,
            facts,
            "Render organization ID and Organization Audit log API key are not configured."
                .to_owned(),
        );
    };
    if !ctx.inputs.org_audit_token_configured {
        facts.push(
            "org-key-missing",
            "Organization Audit log API key not configured",
            format!("orgId `{org_id}` is configured without a read-only `{SCOPE_ORG_AUDIT_KEY}`."),
            "Open Compliance Render connection",
        );
        return ctx.finish(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, unconfigured_reason),
            Outcome::InsufficientEvidence,
            facts,
            format!("No Organization Audit log API key is configured for org `{org_id}`."),
        );
    }
    if let Some(error) = ctx.inputs.org_audit_logs_error {
        facts.gap(
            "org-audit-error",
            SCOPE_ORG_AUDIT_KEY,
            error,
            "Render GET /v1/organizations/{orgId}/audit-logs",
        );
        return ctx.finish(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!("Could not read Render organization audit logs for org `{org_id}`."),
        );
    }
    let Some(lookback_days) = ctx.params.org_audit_log_lookback_days else {
        facts.push(
            "lookback-unset",
            "Parameter not set",
            "orgAuditLogLookbackDays is not configured; set a value between 1 and 90 days."
                .to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!("orgAuditLogLookbackDays is unset for Render org `{org_id}`."),
            &["Organization audit log lookback window"],
        );
    };
    if lookback_days == 0 || lookback_days > RENDER_AUDIT_LOG_MAX_RETENTION_DAYS {
        facts.push(
            "lookback-invalid",
            "Lookback outside Render retention",
            format!(
                "orgAuditLogLookbackDays ({lookback_days}) must be between 1 and {RENDER_AUDIT_LOG_MAX_RETENTION_DAYS} days."
            ),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "orgAuditLogLookbackDays ({lookback_days}) is outside Render's 1..={RENDER_AUDIT_LOG_MAX_RETENTION_DAYS} day retention window."
            ),
            &["Organization audit log lookback window"],
        );
    }
    let Some(window) = &ctx.inputs.org_audit_logs else {
        facts.push(
            "org-audit-missing",
            "Evidence gap",
            format!("Organization audit logs for `{org_id}` were not collected."),
            "Render GET /v1/organizations/{orgId}/audit-logs",
        );
        return ctx.finish(
            ORG_AUDIT_LOGS_ACTIVE,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Outcome::InsufficientEvidence,
            facts,
            format!("Organization audit logs were not collected for org `{org_id}`."),
        );
    };
    let count = window.events.len();
    let distinct: BTreeSet<&str> = window.events.iter().map(|e| e.event.as_str()).collect();
    let count_phrase = if window.sampled {
        format!("at least {count} events (newest-first sample)")
    } else {
        format!("{count} events")
    };
    facts.push(
        "org-audit-summary",
        "Organization audit log window",
        format!(
            "Org `{org_id}` queried {} to {} ({lookback_days}d): {count_phrase} across {} distinct event types.",
            window.start_time.to_rfc3339(),
            window.end_time.to_rfc3339(),
            distinct.len(),
        ),
        "Render GET /v1/organizations/{orgId}/audit-logs",
    );
    let outcome = if count > 0 {
        Outcome::Passed
    } else {
        Outcome::Failed
    };
    ctx.finish_window(
        ORG_AUDIT_LOGS_ACTIVE,
        Coverage::complete(),
        outcome,
        facts,
        format!(
            "Observed {count_phrase} in Render organization audit logs for org `{org_id}` over the last {lookback_days} days."
        ),
        Some(window.start_time),
    )
}

// =============================================================================
// Rule 6: render-admin-count
// =============================================================================
fn eval_admin_count(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 { ADMIN_COUNT_V1 } else { ADMIN_COUNT };
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                rule,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                "Could not read Render workspace metadata for admin count check.".to_owned(),
            );
        }
    };
    if v1 {
        if is_personal_workspace(owner) {
            facts.push(
                "plan-gate",
                "Single-user Hobby workspace",
                "Multi-member admin count bounds apply to team workspaces on Pro, Scale, or Enterprise."
                    .to_owned(),
                "Render GET /v1/owners",
            );
            return ctx.finish(
                rule,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                format!("Workspace {} is a single-user Hobby workspace.", owner.name),
            );
        }
    } else if ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
    {
        facts.push(
            "plan-gate",
            "Hobby or personal single-member workspace",
            format!(
                "Multi-member admin count bounds apply to team workspaces on Pro, Scale, or Enterprise; Hobby and personal workspaces cannot add team members (plan: {}, owner type: {}).",
                ctx.inputs.plan.label(),
                owner.owner_type
            ),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Workspace {} is a single-member Hobby or personal workspace (plan: {}).",
                owner.name,
                ctx.inputs.plan.label()
            ),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Could not read Render workspace members for {}.",
                owner.name
            ),
        );
    }
    if ctx.inputs.members.is_empty() {
        facts.push(
            "empty-members",
            "Evidence gap",
            "Render workspace member list was empty.".to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("Render workspace {} returned no members.", owner.name),
        );
    }
    let min = ctx.params.min_admins;
    let max = ctx.params.max_admins;
    if min.is_none() && max.is_none() {
        facts.push(
            "bounds-unset",
            "Parameters not set",
            "Configure at least one of minAdmins or maxAdmins to judge workspace ADMIN count."
                .to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!("Neither minAdmins nor maxAdmins is set for {}.", owner.name),
            &["Minimum admins", "Maximum admins"],
        );
    }
    if let (Some(lo), Some(hi)) = (min, max)
        && lo > hi
    {
        facts.push(
            "bounds-invalid",
            "Invalid bounds",
            format!("minAdmins ({lo}) exceeds maxAdmins ({hi})."),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!("Invalid admin count bounds configured for {}.", owner.name),
            &["Minimum admins", "Maximum admins"],
        );
    }
    let admins: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_active_member(member) && is_admin_member(member))
        .collect();
    let unknown_admins: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_unknown_member_status(member) && is_admin_member(member))
        .collect();
    let count = u64::try_from(admins.len()).unwrap_or(u64::MAX);
    let unknown = u64::try_from(unknown_admins.len()).unwrap_or(u64::MAX);
    let confirmed_below_min = min.is_some_and(|lo| count.saturating_add(unknown) < u64::from(lo));
    let confirmed_above_max = max.is_some_and(|hi| count > u64::from(hi));
    for admin in &admins {
        if confirmed_above_max {
            facts.push_fail(
                ("member", &admin.user_id, Some(&admin.email)),
                format!("admin-{}", admin.user_id),
                "Active ADMIN",
                format!(
                    "{} ({}) holds ADMIN (mfaEnabled: {:?}).",
                    admin.name, admin.email, admin.mfa_enabled
                ),
                "Render GET /v1/owners/{ownerId}/members",
            );
        } else {
            facts.push_pass(
                format!("admin-{}", admin.user_id),
                "Active ADMIN",
                format!(
                    "{} ({}) holds ADMIN (mfaEnabled: {:?}).",
                    admin.name, admin.email, admin.mfa_enabled
                ),
                "Render GET /v1/owners/{ownerId}/members",
            );
        }
    }
    for admin in &unknown_admins {
        facts.push_undecided(
            format!("admin-status-{}", admin.user_id),
            "ADMIN member status absent",
            format!(
                "{} ({}) holds ADMIN with missing or unknown status ({:?}).",
                admin.name, admin.email, admin.status
            ),
            "Render GET /v1/owners/{ownerId}/members",
        );
    }
    facts.push(
        "summary",
        "Admin count summary",
        format!(
            "{count} active ADMIN members ({unknown} ADMIN with unknown status) in {} (minAdmins: {:?}, maxAdmins: {:?}).",
            owner.name, min, max
        ),
        "Render GET /v1/owners/{ownerId}/members",
    );
    let coverage = if unknown > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if confirmed_below_min || confirmed_above_max {
        Outcome::Failed
    } else if unknown > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        rule,
        coverage,
        outcome,
        facts,
        format!(
            "{count} active ADMIN members in Render workspace {} (min: {:?}, max: {:?}).",
            owner.name, min, max
        ),
    )
}

// =============================================================================
// Rule 7: render-members-linked-to-people
// =============================================================================
fn eval_members_linked_to_people(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        MEMBERS_LINKED_TO_PEOPLE_V1
    } else {
        MEMBERS_LINKED_TO_PEOPLE
    };
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                rule,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                "Could not read Render workspace metadata.".to_owned(),
            );
        }
    };
    if v1 {
        if is_personal_workspace(owner) {
            facts.push(
                "plan-gate",
                "Single-user Hobby workspace",
                "Multi-member team rosters require Pro, Scale, or Enterprise.".to_owned(),
                "Render GET /v1/owners",
            );
            return ctx.finish(
                rule,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                format!("Workspace {} is a single-user Hobby workspace.", owner.name),
            );
        }
    } else if ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
    {
        facts.push(
            "plan-gate",
            "Hobby or personal single-member workspace",
            format!(
                "Multi-member team rosters require Pro, Scale, or Enterprise; Hobby and personal workspaces cannot add team members (plan: {}, owner type: {}).",
                ctx.inputs.plan.label(),
                owner.owner_type
            ),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Workspace {} is a single-member Hobby or personal workspace (plan: {}).",
                owner.name,
                ctx.inputs.plan.label()
            ),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Could not read Render workspace members for {}.",
                owner.name
            ),
        );
    }
    let active: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_active_member(member))
        .collect();
    let unknown_status_members: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_unknown_member_status(member))
        .collect();
    if active.is_empty() && unknown_status_members.is_empty() {
        facts.push(
            "empty-members",
            "Evidence gap",
            "No active Render workspace members were returned.".to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "No active Render workspace members returned for {}.",
                owner.name
            ),
        );
    }
    if !ctx.inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&ctx.inputs.hr_roster_conflicts);
        facts.push(
            "hr-roster-gap",
            "Evidence gap",
            detail.clone(),
            "Open Compliance HR roster",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Outcome::InsufficientEvidence,
            facts,
            detail,
        );
    }
    let Some(roster) = ctx.inputs.hr_roster.as_ref().filter(|r| r.complete) else {
        let detail = match &ctx.inputs.hr_roster {
            Some(partial) if !partial.sources.is_empty() => {
                hr_incomplete_detail(partial, ctx.inputs.hr_roster_provider)
            }
            _ => "No complete HR people roster is available in hr_rosters.".to_owned(),
        };
        facts.push(
            "hr-roster-gap",
            "Evidence gap",
            detail,
            "Open Compliance HR roster",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(
                    ctx.inputs.hr_roster.is_some(),
                ),
            ),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "No complete HR roster is available to match members in {}.",
                owner.name
            ),
        );
    };
    // A list kept by hand is named: only a member's confirmation vouches for it.
    let names_source =
        !roster.sources.is_empty() || ctx.inputs.hr_roster_provider == Some(people_list::PROVIDER);
    let source = hr_roster_source_label(roster, ctx.inputs.hr_roster_provider);
    let mut active_hr_by_email: BTreeMap<String, Vec<&crate::hr_roster::Person>> = BTreeMap::new();
    for person in &roster.people {
        if person.status == HrStatus::Active
            && let Some(email) = person.key(MatchKey::WorkEmail)
        {
            active_hr_by_email.entry(email).or_default().push(person);
        }
    }
    let conflicting_hr_emails: BTreeSet<String> = roster
        .conflicts
        .iter()
        .map(|conflict| conflict.work_email.trim().to_ascii_lowercase())
        .filter(|email| !email.is_empty())
        .collect();
    let approved_external: BTreeSet<&str> = ctx
        .params
        .approved_external_emails
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let mut coverage = Coverage::complete();
    let mut unmatched: usize = 0;
    let mut matched: usize = 0;
    let mut conflicting_members: usize = 0;
    for member in &active {
        let email = member.email.trim().to_ascii_lowercase();
        if let Some(people) = active_hr_by_email.get(&email) {
            matched = matched.saturating_add(1);
            let (detail, obs_source) = if names_source {
                let mut person_sources: Vec<String> = Vec::new();
                for person in people {
                    let label = hr_person_source_label(person, ctx.inputs.hr_roster_provider);
                    if !person_sources.contains(&label) {
                        person_sources.push(label);
                    }
                }
                let person_source = person_sources.join(", ");
                (
                    format!(
                        "{} ({}) matches an active HR roster person (from {person_source}).",
                        member.name, member.email
                    ),
                    format!(
                        "Render GET /v1/owners/{{ownerId}}/members; {person_source} people roster"
                    ),
                )
            } else {
                (
                    format!(
                        "{} ({}) matches an active HR roster person.",
                        member.name, member.email
                    ),
                    "Render GET /v1/owners/{ownerId}/members".to_owned(),
                )
            };
            facts.push_pass(
                format!("member-{}", member.user_id),
                "Matched to active HR person",
                detail,
                obs_source,
            );
        } else if conflicting_hr_emails.contains(email.as_str()) {
            conflicting_members = conflicting_members.saturating_add(1);
            facts.push_undecided(
                format!("member-conflict-{}", member.user_id),
                "Conflicting HR record",
                format!(
                    "{} ({}) matches conflicting HR records across connected HR sources.",
                    member.name, member.email
                ),
                "Open Compliance people roster",
            );
        } else if approved_external.contains(email.as_str()) {
            matched = matched.saturating_add(1);
            facts.push_pass(
                format!("member-{}", member.user_id),
                "Approved external account",
                format!(
                    "{} ({}) is listed in approvedExternalEmails.",
                    member.name, member.email
                ),
                "Open Compliance Render parameters",
            );
        } else {
            unmatched = unmatched.saturating_add(1);
            facts.push_fail(
                ("member", &member.user_id, Some(&member.email)),
                format!("member-{}", member.user_id),
                "Unmatched Render member",
                format!(
                    "{} ({}, {}) matched no active HR roster person and is not in approvedExternalEmails.",
                    member.name, member.email, member.workspace_role
                ),
                "Render GET /v1/owners/{ownerId}/members",
            );
        }
    }
    let unknown_status = unknown_status_members.len();
    for member in &unknown_status_members {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push_undecided(
            format!("member-status-{}", member.user_id),
            "Member status absent",
            format!(
                "{} ({}) has missing or unknown status ({:?}); active membership could not be confirmed.",
                member.name, member.email, member.status
            ),
            "Render GET /v1/owners/{ownerId}/members",
        );
    }
    let conflicts = roster.conflicts.len();
    for obs in crate::hr_roster::conflict_observations(&roster.conflicts, ctx.finished_at) {
        facts.push_undecided(obs.key, obs.label, obs.detail, obs.source);
    }
    let summary_detail = if !names_source {
        format!(
            "Checked {} active members in {}: {matched} matched or approved external, {unmatched} unmatched, {unknown_status} unknown status.",
            active.len(),
            owner.name
        )
    } else if conflicts == 0 {
        format!(
            "Checked {} active members in {} against {source} HR roster: {matched} matched or approved external, {unmatched} unmatched, {unknown_status} unknown status.",
            active.len(),
            owner.name
        )
    } else {
        format!(
            "Checked {} active members in {} against {source} HR roster: {matched} matched or approved external, {unmatched} unmatched, {unknown_status} unknown status, {conflicts} conflicting HR record(s).",
            active.len(),
            owner.name
        )
    };
    let summary_source = if names_source {
        format!("Render GET /v1/owners/{{ownerId}}/members; {source} people roster")
    } else {
        "Render GET /v1/owners/{ownerId}/members".to_owned()
    };
    facts.push(
        "summary",
        "Member roster linkage summary",
        summary_detail,
        summary_source,
    );
    let outcome = if unmatched > 0 {
        Outcome::Failed
    } else if unknown_status > 0 || conflicts > 0 || conflicting_members > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = if !names_source {
        format!(
            "Checked {} active Render members in {} against HR roster ({unmatched} unmatched).",
            active.len(),
            owner.name
        )
    } else {
        format!(
            "Checked {} active Render members in {} against {source} HR roster ({unmatched} unmatched).",
            active.len(),
            owner.name
        )
    };
    ctx.finish(rule, coverage, outcome, facts, description)
}

// =============================================================================
// Rule 8: render-members-allowed-domains
// =============================================================================
fn eval_members_allowed_domains(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        MEMBERS_ALLOWED_DOMAINS_V1
    } else {
        MEMBERS_ALLOWED_DOMAINS
    };
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                rule,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                "Could not read Render workspace metadata.".to_owned(),
            );
        }
    };
    if v1 {
        if is_personal_workspace(owner) {
            facts.push(
                "plan-gate",
                "Single-user Hobby workspace",
                "Multi-member email domain restrictions require Pro, Scale, or Enterprise."
                    .to_owned(),
                "Render GET /v1/owners",
            );
            return ctx.finish(
                rule,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                format!("Workspace {} is a single-user Hobby workspace.", owner.name),
            );
        }
    } else if ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
    {
        facts.push(
            "plan-gate",
            "Hobby or personal single-member workspace",
            format!(
                "Multi-member email domain restrictions require Pro, Scale, or Enterprise; Hobby and personal workspaces cannot add team members (plan: {}, owner type: {}).",
                ctx.inputs.plan.label(),
                owner.owner_type
            ),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Workspace {} is a single-member Hobby or personal workspace (plan: {}).",
                owner.name,
                ctx.inputs.plan.label()
            ),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Could not read Render workspace members for {}.",
                owner.name
            ),
        );
    }
    let active: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_active_member(member))
        .collect();
    let unknown_status_members: Vec<&TeamMember> = ctx
        .inputs
        .members
        .iter()
        .filter(|member| is_unknown_member_status(member))
        .collect();
    if active.is_empty() && unknown_status_members.is_empty() {
        facts.push(
            "empty-members",
            "Evidence gap",
            "No active Render workspace members were returned.".to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("No active Render members returned for {}.", owner.name),
        );
    }
    let allowed_domains = ctx
        .params
        .allowed_member_domains
        .as_deref()
        .unwrap_or_default();
    if allowed_domains.is_empty() {
        facts.push(
            "domains-unset",
            "Parameter not set",
            "allowedMemberDomains is unset or empty.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!("allowedMemberDomains is not configured for {}.", owner.name),
            &["Allowed member domains"],
        );
    }
    let allowed_set: BTreeSet<&str> = allowed_domains.iter().map(String::as_str).collect();
    let approved_external: BTreeSet<&str> = ctx
        .params
        .approved_external_emails
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let mut coverage = Coverage::complete();
    let mut violations: usize = 0;
    for member in &active {
        let email = member.email.trim().to_ascii_lowercase();
        let domain = email.rsplit_once('@').map(|(_, dom)| dom).unwrap_or("");
        if approved_external.contains(email.as_str()) || allowed_set.contains(domain) {
            facts.push_pass(
                format!("member-{}", member.user_id),
                "Approved email domain",
                format!("{} ({}) is permitted.", member.name, member.email),
                "Render GET /v1/owners/{ownerId}/members",
            );
        } else {
            violations = violations.saturating_add(1);
            facts.push_fail(
                ("member", &member.user_id, Some(&member.email)),
                format!("member-{}", member.user_id),
                "Outside allowed email domains",
                format!(
                    "{} ({}, {}) uses unapproved domain `{domain}`.",
                    member.name, member.email, member.workspace_role
                ),
                "Render GET /v1/owners/{ownerId}/members",
            );
        }
    }
    let unknown_status = unknown_status_members.len();
    for member in &unknown_status_members {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push_undecided(
            format!("member-status-{}", member.user_id),
            "Member status absent",
            format!(
                "{} ({}) has missing or unknown status ({:?}); active membership could not be confirmed.",
                member.name, member.email, member.status
            ),
            "Render GET /v1/owners/{ownerId}/members",
        );
    }
    facts.push(
        "summary",
        "Member domain summary",
        format!(
            "Checked {} active members against {} allowed domains: {violations} outside allowed domains, {unknown_status} unknown status.",
            active.len(),
            allowed_domains.len()
        ),
        "Render GET /v1/owners/{ownerId}/members",
    );
    let outcome = if violations > 0 {
        Outcome::Failed
    } else if unknown_status > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        rule,
        coverage,
        outcome,
        facts,
        format!(
            "Checked email domains for {} active Render members in {} ({violations} outside allowed domains).",
            active.len(),
            owner.name
        ),
    )
}

// =============================================================================
// Rule 9: render-no-inactive-members
// =============================================================================
fn eval_no_inactive_members(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        NO_INACTIVE_MEMBERS_V1
    } else {
        NO_INACTIVE_MEMBERS
    };
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                rule,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                "Could not read Render workspace metadata.".to_owned(),
            );
        }
    };
    if v1 {
        if is_personal_workspace(owner) {
            facts.push(
                "plan-gate",
                "Single-user Hobby workspace",
                "Multi-member team rosters require Pro, Scale, or Enterprise.".to_owned(),
                "Render GET /v1/owners",
            );
            return ctx.finish(
                rule,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                format!("Workspace {} is a single-user Hobby workspace.", owner.name),
            );
        }
    } else if ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
    {
        facts.push(
            "plan-gate",
            "Hobby or personal single-member workspace",
            format!(
                "Multi-member team rosters require Pro, Scale, or Enterprise; Hobby and personal workspaces cannot add team members (plan: {}, owner type: {}).",
                ctx.inputs.plan.label(),
                owner.owner_type
            ),
            "Render GET /v1/owners",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Workspace {} is a single-member Hobby or personal workspace (plan: {}).",
                owner.name,
                ctx.inputs.plan.label()
            ),
        );
    }
    if let Some(error) = ctx.inputs.members_error {
        facts.gap(
            "members-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.members.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Could not read Render workspace members for {}.",
                owner.name
            ),
        );
    }
    if ctx.inputs.members.is_empty() {
        facts.push(
            "empty-members",
            "Evidence gap",
            "Render workspace member list was empty.".to_owned(),
            "Render GET /v1/owners/{ownerId}/members",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Outcome::InsufficientEvidence,
            facts,
            format!("Render workspace {} returned no members.", owner.name),
        );
    }
    let mut inactive: usize = 0;
    let mut unknown_status: usize = 0;
    for member in &ctx.inputs.members {
        if is_inactive_member(member) {
            inactive = inactive.saturating_add(1);
            facts.push_fail(
                ("member", &member.user_id, Some(&member.email)),
                format!("member-{}", member.user_id),
                "Inactive workspace member",
                format!(
                    "{} ({}, {}) has status inactive.",
                    member.name, member.email, member.workspace_role
                ),
                "Render GET /v1/owners/{ownerId}/members",
            );
        } else if !is_active_member(member) {
            unknown_status = unknown_status.saturating_add(1);
            facts.push_undecided(
                format!("member-{}", member.user_id),
                "Member status absent",
                format!(
                    "{} ({}) has missing or unknown status ({:?}).",
                    member.name, member.email, member.status
                ),
                "Render GET /v1/owners/{ownerId}/members",
            );
        }
    }
    facts.push(
        "summary",
        "Member status summary",
        format!(
            "Checked {} members in {}: {inactive} inactive, {unknown_status} with unknown status.",
            ctx.inputs.members.len(),
            owner.name
        ),
        "Render GET /v1/owners/{ownerId}/members",
    );
    let coverage = if unknown_status > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if inactive > 0 {
        Outcome::Failed
    } else if unknown_status > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        rule,
        coverage,
        outcome,
        facts,
        format!(
            "Checked {} Render workspace members in {} ({inactive} inactive).",
            ctx.inputs.members.len(),
            owner.name
        ),
    )
}

// =============================================================================
// Rule 10: render-postgres-ip-allowlist-restricted
// =============================================================================
fn eval_postgres_ip_allowlist(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.postgres_error {
        facts.gap(
            "postgres-error",
            SCOPE_POSTGRES_READ,
            error,
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            POSTGRES_IP_ALLOWLIST_RESTRICTED,
            Coverage::interrupted(!ctx.inputs.postgres.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Postgres instances to check IP allow lists.".to_owned(),
        );
    }
    let excluded: BTreeSet<&str> = ctx
        .params
        .excluded_postgres_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let in_scope: Vec<&super::PostgresInstance> = ctx
        .inputs
        .postgres
        .iter()
        .filter(|pg| pg.is_active() && !excluded.contains(pg.id.as_str()))
        .collect();
    let mut failed: usize = 0;
    let mut missing_field: usize = 0;
    for pg in &in_scope {
        let Some(allow_list) = &pg.ip_allow_list else {
            missing_field = missing_field.saturating_add(1);
            facts.push_undecided(
                format!("pg-{}", pg.id),
                "Postgres ipAllowList missing",
                format!("{} ({}) omitted ipAllowList.", pg.name, pg.id),
                "Render GET /v1/postgres",
            );
            continue;
        };
        let bad = check_cidr_list(
            allow_list,
            ctx.params.min_allowed_prefix_length,
            ctx.params.approved_external_cidrs.as_deref(),
        );
        if bad.is_empty() {
            facts.push_pass(
                format!("pg-{}", pg.id),
                "Postgres IP allow list restricted",
                format!(
                    "{} ({}, role: {}) has {} permitted CIDR entries.",
                    pg.name,
                    pg.id,
                    pg.instance_role.as_deref().unwrap_or("primary"),
                    allow_list.len()
                ),
                "Render GET /v1/postgres",
            );
        } else {
            failed = failed.saturating_add(1);
            facts.push_fail(
                ("postgres", &pg.id, Some(&pg.name)),
                format!("pg-{}", pg.id),
                "Postgres IP allow list unrestricted",
                format!(
                    "{} ({}, role: {}) has non-compliant CIDR(s): {}.",
                    pg.name,
                    pg.id,
                    pg.instance_role.as_deref().unwrap_or("primary"),
                    bad.join(", ")
                ),
                "Render GET /v1/postgres",
            );
        }
    }
    facts.push(
        "summary",
        "Postgres IP allow list summary",
        format!(
            "Checked {} active in-scope Render Postgres instances: {failed} non-compliant, {missing_field} missing ipAllowList.",
            in_scope.len()
        ),
        "Render GET /v1/postgres",
    );
    let coverage = if missing_field > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if missing_field > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(in_scope.len())
    };
    ctx.finish(
        POSTGRES_IP_ALLOWLIST_RESTRICTED,
        coverage,
        outcome,
        facts,
        format!(
            "Checked IP allow lists on {} active Render Postgres instances ({failed} non-compliant).",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 11: render-key-value-ip-allowlist-restricted
// =============================================================================
fn eval_key_value_ip_allowlist(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.key_value_error {
        facts.gap(
            "kv-error",
            SCOPE_KEY_VALUE_READ,
            error,
            "Render GET /v1/key-value",
        );
        return ctx.finish(
            KEY_VALUE_IP_ALLOWLIST_RESTRICTED,
            Coverage::interrupted(!ctx.inputs.key_value.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Key Value instances to check IP allow lists.".to_owned(),
        );
    }
    let in_scope: Vec<&super::KeyValueInstance> = ctx
        .inputs
        .key_value
        .iter()
        .filter(|kv| kv.is_active())
        .collect();
    let mut failed: usize = 0;
    let mut missing_field: usize = 0;
    for kv in &in_scope {
        let Some(allow_list) = &kv.ip_allow_list else {
            missing_field = missing_field.saturating_add(1);
            facts.push_undecided(
                format!("kv-{}", kv.id),
                "Key Value ipAllowList missing",
                format!("{} ({}) omitted ipAllowList.", kv.name, kv.id),
                "Render GET /v1/key-value",
            );
            continue;
        };
        let bad = check_cidr_list(
            allow_list,
            ctx.params.min_allowed_prefix_length,
            ctx.params.approved_external_cidrs.as_deref(),
        );
        if bad.is_empty() {
            facts.push_pass(
                format!("kv-{}", kv.id),
                "Key Value IP allow list restricted",
                format!(
                    "{} ({}) has {} permitted CIDR entries.",
                    kv.name,
                    kv.id,
                    allow_list.len()
                ),
                "Render GET /v1/key-value",
            );
        } else {
            failed = failed.saturating_add(1);
            facts.push_fail(
                ("key-value", &kv.id, Some(&kv.name)),
                format!("kv-{}", kv.id),
                "Key Value IP allow list unrestricted",
                format!(
                    "{} ({}) has non-compliant CIDR(s): {}.",
                    kv.name,
                    kv.id,
                    bad.join(", ")
                ),
                "Render GET /v1/key-value",
            );
        }
    }
    facts.push(
        "summary",
        "Key Value IP allow list summary",
        format!(
            "Checked {} active Render Key Value instances: {failed} non-compliant, {missing_field} missing ipAllowList.",
            in_scope.len()
        ),
        "Render GET /v1/key-value",
    );
    let coverage = if missing_field > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if missing_field > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(in_scope.len())
    };
    ctx.finish(
        KEY_VALUE_IP_ALLOWLIST_RESTRICTED,
        coverage,
        outcome,
        facts,
        format!(
            "Checked IP allow lists on {} active Render Key Value instances ({failed} non-compliant).",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 12: render-postgres-pitr-available
// =============================================================================
fn eval_postgres_pitr(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.postgres_error {
        facts.gap(
            "postgres-error",
            SCOPE_POSTGRES_READ,
            error,
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            POSTGRES_PITR_AVAILABLE,
            Coverage::interrupted(!ctx.inputs.postgres.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Postgres instances for PITR verification.".to_owned(),
        );
    }
    if let Some(req_days) = ctx.params.min_recovery_window_days
        && (req_days == 0 || req_days > RENDER_PITR_MAX_RETENTION_DAYS)
    {
        facts.push(
            "pitr-window-invalid",
            "PITR window outside Render retention",
            format!(
                "minRecoveryWindowDays ({req_days}) must be between 1 and {RENDER_PITR_MAX_RETENTION_DAYS} days."
            ),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            POSTGRES_PITR_AVAILABLE,
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "minRecoveryWindowDays ({req_days}) is outside Render's 1..={RENDER_PITR_MAX_RETENTION_DAYS} day PITR retention window."
            ),
            &["Minimum recovery window"],
        );
    }
    let primaries: Vec<&super::PostgresInstance> = ctx
        .inputs
        .postgres
        .iter()
        .filter(|pg| pg.is_active() && pg.is_primary())
        .collect();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = 0;
    let mut free_gated: usize = 0;
    for pg in &primaries {
        let plan_lower = pg
            .plan
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if plan_lower == "free" {
            free_gated = free_gated.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_undecided(
                format!("pg-{}", pg.id),
                "Free Postgres plan (PITR unavailable)",
                format!(
                    "{} ({}) runs on the Free compute plan, which does not support PITR backups (expiresAt: {:?}).",
                    pg.name,
                    pg.id,
                    pg.expires_at.map(|t| t.to_rfc3339())
                ),
                "Render GET /v1/postgres",
            );
            continue;
        }
        let Some(read) = ctx.inputs.postgres_recovery.get(&pg.id) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            facts.push_undecided(
                format!("pg-{}", pg.id),
                "Recovery status not collected",
                format!(
                    "PITR recovery status was not collected for {} ({}).",
                    pg.name, pg.id
                ),
                "Render GET /v1/postgres/{postgresId}/recovery",
            );
            continue;
        };
        if let Some(error) = read.error {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, coverage_reason(error));
            facts.item_gap(
                &format!("pg-{}", pg.id),
                SCOPE_POSTGRES_READ,
                error,
                "Render GET /v1/postgres/{postgresId}/recovery",
            );
            continue;
        }
        let Some(recovery) = &read.recovery else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_undecided(
                format!("pg-{}", pg.id),
                "Recovery status absent",
                format!(
                    "{} ({}) returned no recovery status object.",
                    pg.name, pg.id
                ),
                "Render GET /v1/postgres/{postgresId}/recovery",
            );
            continue;
        };
        let status = recovery.recovery_status.trim();
        if status.eq_ignore_ascii_case("AVAILABLE") {
            let Some(starts_at) = recovery.starts_at else {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("pg-{}", pg.id),
                    "PITR startsAt absent",
                    format!(
                        "{} ({}) reported AVAILABLE without startsAt.",
                        pg.name, pg.id
                    ),
                    "Render GET /v1/postgres/{postgresId}/recovery",
                );
                continue;
            };
            if let Some(req_days) = ctx.params.min_recovery_window_days {
                if req_days > 3 && !ctx.inputs.plan.is_pro_or_higher() {
                    free_gated = free_gated.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::OutOfLicence);
                    facts.push_undecided(
                        format!("pg-{}", pg.id),
                        "PITR window requires Pro+ workspace",
                        format!(
                            "{} ({}) has PITR AVAILABLE, but a {req_days}-day window (>3d) requires a confirmed Pro, Scale, or Enterprise workspace plan.",
                            pg.name, pg.id
                        ),
                        "Render GET /v1/postgres/{postgresId}/recovery",
                    );
                    continue;
                }
                let required = days_delta(req_days);
                let window_ok = required
                    .is_some_and(|delta| elapsed_at_least(starts_at, ctx.finished_at, delta));
                if !window_ok {
                    let window_hours = ctx.finished_at.signed_duration_since(starts_at).num_hours();
                    match pg.created_at {
                        None => {
                            undecided = undecided.saturating_add(1);
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_undecided(
                                format!("pg-{}", pg.id),
                                "PITR window unconfirmed (createdAt absent)",
                                format!(
                                    "{} ({}) PITR starts at {} ({window_hours}h window, shorter than {req_days}d), and createdAt was omitted so database age cannot be confirmed.",
                                    pg.name,
                                    pg.id,
                                    starts_at.to_rfc3339(),
                                ),
                                "Render GET /v1/postgres/{postgresId}/recovery",
                            );
                            continue;
                        }
                        Some(created)
                            if required.is_some_and(|delta| {
                                elapsed_at_least(created, ctx.finished_at, delta)
                            }) =>
                        {
                            failed = failed.saturating_add(1);
                            facts.push_fail(
                                ("postgres", &pg.id, Some(&pg.name)),
                                format!("pg-{}", pg.id),
                                "PITR window shorter than required",
                                format!(
                                    "{} ({}) PITR starts at {} ({window_hours}h window), shorter than required {req_days}d.",
                                    pg.name,
                                    pg.id,
                                    starts_at.to_rfc3339(),
                                ),
                                "Render GET /v1/postgres/{postgresId}/recovery",
                            );
                            continue;
                        }
                        Some(_) => {
                            undecided = undecided.saturating_add(1);
                            coverage = coverage.and(true, CoverageReason::TooEarly);
                            facts.push_undecided(
                                format!("pg-{}", pg.id),
                                "PITR window still accumulating",
                                format!(
                                    "{} ({}) is newer than {req_days}d and currently has a {window_hours}h PITR window.",
                                    pg.name, pg.id
                                ),
                                "Render GET /v1/postgres/{postgresId}/recovery",
                            );
                            continue;
                        }
                    }
                }
            }
            facts.push_pass(
                format!("pg-{}", pg.id),
                "PITR available",
                format!(
                    "{} ({}, plan: {}) has recoveryStatus AVAILABLE since {}.",
                    pg.name,
                    pg.id,
                    pg.plan.as_deref().unwrap_or("paid"),
                    starts_at.to_rfc3339()
                ),
                "Render GET /v1/postgres/{postgresId}/recovery",
            );
        } else if status.eq_ignore_ascii_case("BACKUP_NOT_READY") {
            match (ctx.params.initial_backup_grace_hours, pg.created_at) {
                (Some(grace), Some(created))
                    if hours_delta(grace)
                        .is_none_or(|delta| elapsed_less_than(created, ctx.finished_at, delta)) =>
                {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::TooEarly);
                    facts.push_undecided(
                        format!("pg-{}", pg.id),
                        "PITR initial backup in grace period",
                        format!(
                            "{} ({}) reports BACKUP_NOT_READY within initialBackupGraceHours.",
                            pg.name, pg.id
                        ),
                        "Render GET /v1/postgres/{postgresId}/recovery",
                    );
                }
                (Some(_), None) => {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_undecided(
                        format!("pg-{}", pg.id),
                        "PITR initial backup grace unconfirmed (createdAt absent)",
                        format!(
                            "{} ({}) reports BACKUP_NOT_READY and omitted createdAt, so initialBackupGraceHours cannot be evaluated.",
                            pg.name, pg.id
                        ),
                        "Render GET /v1/postgres/{postgresId}/recovery",
                    );
                }
                _ => {
                    failed = failed.saturating_add(1);
                    facts.push_fail(
                        ("postgres", &pg.id, Some(&pg.name)),
                        format!("pg-{}", pg.id),
                        "PITR backup not ready",
                        format!(
                            "{} ({}) reports recoveryStatus BACKUP_NOT_READY past initial provisioning grace.",
                            pg.name, pg.id
                        ),
                        "Render GET /v1/postgres/{postgresId}/recovery",
                    );
                }
            }
        } else if status.eq_ignore_ascii_case("NOT_AVAILABLE") {
            failed = failed.saturating_add(1);
            facts.push_fail(
                ("postgres", &pg.id, Some(&pg.name)),
                format!("pg-{}", pg.id),
                "PITR not available",
                format!("{} ({}) reports recoveryStatus `{status}`.", pg.name, pg.id),
                "Render GET /v1/postgres/{postgresId}/recovery",
            );
        } else {
            // Source: https://api-docs.render.com/openapi/render-public-api-1.json
            // (recoveryStatus enum: AVAILABLE, BACKUP_NOT_READY, NOT_AVAILABLE)
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_undecided(
                format!("pg-{}", pg.id),
                "PITR recoveryStatus unknown",
                format!(
                    "{} ({}) returned unrecognized recoveryStatus `{status}`.",
                    pg.name, pg.id
                ),
                "Render GET /v1/postgres/{postgresId}/recovery",
            );
        }
    }
    facts.push(
        "summary",
        "Postgres PITR summary",
        format!(
            "Checked {} active primary Render Postgres instances: {failed} failed, {free_gated} plan-gated, {undecided} undecided.",
            primaries.len()
        ),
        "Render GET /v1/postgres/{postgresId}/recovery",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if free_gated > 0 || undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(primaries.len())
    };
    ctx.finish(
        POSTGRES_PITR_AVAILABLE,
        coverage,
        outcome,
        facts,
        format!(
            "Checked PITR recovery on {} active primary Render Postgres instances ({failed} failed, {free_gated} plan-gated).",
            primaries.len()
        ),
    )
}

// =============================================================================
// Rule 13: render-postgres-supported-version
// =============================================================================
fn eval_postgres_supported_version(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.postgres_error {
        facts.gap(
            "postgres-error",
            SCOPE_POSTGRES_READ,
            error,
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            POSTGRES_SUPPORTED_VERSION,
            Coverage::interrupted(!ctx.inputs.postgres.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Postgres instances to check versions.".to_owned(),
        );
    }
    let min_major = ctx
        .params
        .minimum_supported_postgres_major_version
        .unwrap_or(DEFAULT_MIN_POSTGRES_MAJOR_VERSION);
    let active: Vec<&super::PostgresInstance> = ctx
        .inputs
        .postgres
        .iter()
        .filter(|pg| pg.is_active())
        .collect();
    let mut failed: usize = 0;
    let mut unknown: usize = 0;
    for pg in &active {
        match pg.version.as_deref().and_then(parse_major_version) {
            Some(major) if major >= min_major => facts.push_pass(
                format!("pg-{}", pg.id),
                "Supported PostgreSQL version",
                format!(
                    "{} ({}) runs PostgreSQL {major} (>= {min_major}).",
                    pg.name, pg.id
                ),
                "Render GET /v1/postgres",
            ),
            Some(major) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("postgres", &pg.id, Some(&pg.name)),
                    format!("pg-{}", pg.id),
                    "Unsupported PostgreSQL version",
                    format!(
                        "{} ({}) runs EOL PostgreSQL {major} (< {min_major}).",
                        pg.name, pg.id
                    ),
                    "Render GET /v1/postgres",
                );
            }
            None => {
                unknown = unknown.saturating_add(1);
                facts.push_undecided(
                    format!("pg-{}", pg.id),
                    "PostgreSQL version missing",
                    format!(
                        "{} ({}) reported missing or unparseable version ({:?}).",
                        pg.name, pg.id, pg.version
                    ),
                    "Render GET /v1/postgres",
                );
            }
        }
    }
    facts.push(
        "summary",
        "PostgreSQL version summary",
        format!(
            "Checked {} active Render Postgres instances against minimum major version {min_major}: {failed} EOL, {unknown} unknown.",
            active.len()
        ),
        "Render GET /v1/postgres",
    );
    let coverage = if unknown > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if unknown > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(active.len())
    };
    ctx.finish(
        POSTGRES_SUPPORTED_VERSION,
        coverage,
        outcome,
        facts,
        format!(
            "Checked PostgreSQL major versions (>= {min_major}) on {} active Render Postgres instances ({failed} EOL).",
            active.len()
        ),
    )
}

// =============================================================================
// Rule 14: render-production-environments-protected
// =============================================================================
fn eval_production_environments_protected(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.environments_error {
        facts.gap(
            "environments-error",
            SCOPE_PROJECTS_READ,
            error,
            "Render GET /v1/environments",
        );
        return ctx.finish(
            PRODUCTION_ENVIRONMENTS_PROTECTED,
            Coverage::interrupted(!ctx.inputs.environments.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render project environments.".to_owned(),
        );
    }
    if ctx.inputs.environments.is_empty() {
        facts.push(
            "no-environments",
            "No project environments",
            "The Render workspace has no project environments configured.".to_owned(),
            "Render GET /v1/environments",
        );
        return ctx.finish(
            PRODUCTION_ENVIRONMENTS_PROTECTED,
            Coverage::interrupted(false, CoverageReason::NotInUse),
            Outcome::InsufficientEvidence,
            facts,
            "No Render project environments exist to evaluate production protection.".to_owned(),
        );
    }
    let ids = ctx
        .params
        .protected_environment_ids
        .as_deref()
        .unwrap_or_default();
    let patterns = ctx
        .params
        .protected_environment_name_patterns
        .as_deref()
        .unwrap_or_default();
    let id_set: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    let matched: Vec<&super::Environment> = ctx
        .inputs
        .environments
        .iter()
        .filter(|env| {
            id_set.contains(env.id.as_str())
                || (!patterns.is_empty() && {
                    let lower = env.name.trim().to_ascii_lowercase();
                    patterns.iter().any(|pat| lower.contains(pat.as_str()))
                })
        })
        .collect();
    let existing_ids: BTreeSet<&str> = ctx
        .inputs
        .environments
        .iter()
        .map(|env| env.id.as_str())
        .collect();
    let unmatched_ids: Vec<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|id| !existing_ids.contains(*id))
        .collect();
    if matched.is_empty() && unmatched_ids.is_empty() {
        let (reason, blocking_settings): (CoverageReason, &[&str]) =
            if ids.is_empty() && patterns.is_empty() {
                (
                    CoverageReason::SettingNotSet,
                    &[
                        "Protected environment IDs",
                        "Protected environment name patterns",
                    ],
                )
            } else {
                (CoverageReason::UnconfirmedRoster, &[])
            };
        facts.push(
            "scope-unidentified",
            "Production environment scope not matched",
            "Configure protectedEnvironmentIds or protectedEnvironmentNamePatterns matching at least one project environment.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            PRODUCTION_ENVIRONMENTS_PROTECTED,
            Coverage::interrupted(true, reason),
            Outcome::InsufficientEvidence,
            facts,
            "No production Render project environments were identified by configured parameters."
                .to_owned(),
            blocking_settings,
        );
    }
    let mut coverage = Coverage::complete();
    for missing_id in &unmatched_ids {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
        facts.push_undecided(
            format!("env-missing-{missing_id}"),
            "Configured protected environment missing",
            format!(
                "Configured protectedEnvironmentIds entry `{missing_id}` was not found in the workspace."
            ),
            "Open Compliance Render parameters",
        );
    }
    let mut failed: usize = 0;
    let mut unknown: usize = 0;
    for env in &matched {
        match env.protected_status.as_deref() {
            Some(status) if status.eq_ignore_ascii_case("protected") => facts.push_pass(
                format!("env-{}", env.id),
                "Protected environment",
                format!("{} ({}) has protectedStatus: protected.", env.name, env.id),
                "Render GET /v1/environments",
            ),
            Some(status) if status.eq_ignore_ascii_case("unprotected") => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("environment", &env.id, Some(&env.name)),
                    format!("env-{}", env.id),
                    "Unprotected production environment",
                    format!(
                        "{} ({}) has protectedStatus: unprotected.",
                        env.name, env.id
                    ),
                    "Render GET /v1/environments",
                );
            }
            other => {
                unknown = unknown.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("env-{}", env.id),
                    "Environment protection status absent",
                    format!(
                        "{} ({}) reported missing or unknown protectedStatus ({:?}).",
                        env.name, env.id, other
                    ),
                    "Render GET /v1/environments",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Production environment protection summary",
        format!(
            "Checked {} designated production environments: {failed} unprotected, {unknown} unknown, {} configured ID(s) not found.",
            matched.len(),
            unmatched_ids.len()
        ),
        "Render GET /v1/environments",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if unknown > 0 || !unmatched_ids.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        PRODUCTION_ENVIRONMENTS_PROTECTED,
        coverage,
        outcome,
        facts,
        format!(
            "Checked protectedStatus on {} designated Render production environments ({failed} unprotected).",
            matched.len()
        ),
    )
}

// =============================================================================
// Rule 15: render-log-stream-configured
// =============================================================================
fn eval_log_stream_configured(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let owner = match ctx.owner() {
        Ok(owner) => owner,
        Err(error) => {
            facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
            return ctx.finish(
                LOG_STREAM_CONFIGURED,
                Coverage::interrupted(false, coverage_reason(error)),
                Outcome::InsufficientEvidence,
                facts,
                "Could not read Render workspace metadata for log stream check.".to_owned(),
            );
        }
    };
    let endpoint = match &ctx.inputs.owner_log_stream {
        OwnerLogStream::Error(error) => {
            facts.gap(
                "owner-stream-error",
                SCOPE_WORKSPACES_READ,
                *error,
                "Render GET /v1/logs/streams/owner/{ownerId}",
            );
            return ctx.finish(
                LOG_STREAM_CONFIGURED,
                Coverage::interrupted(false, coverage_reason(*error)),
                Outcome::InsufficientEvidence,
                facts,
                format!("Could not read workspace log stream for {}.", owner.name),
            );
        }
        OwnerLogStream::Unchecked => {
            facts.push(
                "owner-stream-unchecked",
                "Evidence gap",
                "Workspace default log stream was not checked during this run.".to_owned(),
                "Render GET /v1/logs/streams/owner/{ownerId}",
            );
            return ctx.finish(
                LOG_STREAM_CONFIGURED,
                Coverage::interrupted(false, CoverageReason::SourceUnavailable),
                Outcome::InsufficientEvidence,
                facts,
                format!(
                    "Workspace default log stream was not read for {}.",
                    owner.name
                ),
            );
        }
        OwnerLogStream::NotConfigured => {
            facts.push(
                "owner-stream-missing",
                "No workspace log stream",
                format!(
                    "Workspace {} ({}) has no default external log stream configured (HTTP 404).",
                    owner.name, owner.id
                ),
                "Render GET /v1/logs/streams/owner/{ownerId}",
            );
            return ctx.finish(
                LOG_STREAM_CONFIGURED,
                Coverage::complete(),
                Outcome::Failed,
                facts,
                format!(
                    "Render workspace {} has no default external log stream.",
                    owner.name
                ),
            );
        }
        OwnerLogStream::Configured(cfg) if cfg.endpoint.trim().is_empty() => {
            facts.push(
                "owner-stream-empty",
                "Empty workspace log stream endpoint",
                format!(
                    "Workspace {} ({}) returned an empty log stream endpoint.",
                    owner.name, owner.id
                ),
                "Render GET /v1/logs/streams/owner/{ownerId}",
            );
            return ctx.finish(
                LOG_STREAM_CONFIGURED,
                Coverage::complete(),
                Outcome::Failed,
                facts,
                format!(
                    "Render workspace {} has an empty log stream endpoint.",
                    owner.name
                ),
            );
        }
        OwnerLogStream::Configured(cfg) => {
            facts.push(
                "owner-stream",
                "Workspace default log stream",
                format!(
                    "Workspace {} streams logs to `{}` (preview setting: {}).",
                    owner.name,
                    cfg.endpoint.trim(),
                    cfg.preview.as_deref().unwrap_or("default")
                ),
                "Render GET /v1/logs/streams/owner/{ownerId}",
            );
            cfg.endpoint.trim()
        }
    };
    if let Some(error) = ctx.inputs.resource_log_streams_error {
        let hobby_override_unavailable = ctx.inputs.plan == Plan::Hobby
            || is_personal_workspace(owner)
            || error == SourceError::PlanNotIncluded;
        if hobby_override_unavailable {
            facts.push(
                "resource-overrides-hobby",
                "Per-resource overrides require Pro+",
                format!(
                    "Workspace default log stream `{endpoint}` is active; per-resource drop overrides are unavailable on Hobby."
                ),
                "Render GET /v1/logs/streams/resource",
            );
            return ctx.finish(
                LOG_STREAM_CONFIGURED,
                Coverage::complete(),
                Outcome::Passed,
                facts,
                format!(
                    "Workspace default log stream is configured for {} (per-resource overrides require Pro+).",
                    owner.name
                ),
            );
        }
        facts.gap(
            "resource-stream-error",
            SCOPE_WORKSPACES_READ,
            error,
            "Render GET /v1/logs/streams/resource",
        );
        return ctx.finish(
            LOG_STREAM_CONFIGURED,
            Coverage::interrupted(true, coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "Could not verify per-resource log stream overrides for {}.",
                owner.name
            ),
        );
    }
    let excluded: BTreeSet<&str> = ctx
        .params
        .excluded_resource_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let ignored_resources: BTreeSet<&str> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| !svc.is_active() || svc.service_type.eq_ignore_ascii_case("static_site"))
        .map(|svc| svc.id.as_str())
        .chain(
            ctx.inputs
                .postgres
                .iter()
                .filter(|pg| !pg.is_active())
                .map(|pg| pg.id.as_str()),
        )
        .chain(
            ctx.inputs
                .key_value
                .iter()
                .filter(|kv| !kv.is_active())
                .map(|kv| kv.id.as_str()),
        )
        .collect();
    let mut dropped: usize = 0;
    for entry in &ctx.inputs.resource_log_streams {
        if excluded.contains(entry.resource_id.as_str())
            || ignored_resources.contains(entry.resource_id.as_str())
        {
            continue;
        }
        if entry.setting.eq_ignore_ascii_case("drop") {
            dropped = dropped.saturating_add(1);
            facts.push_fail(
                ("log-stream", &entry.resource_id, None),
                format!("stream-drop-{}", entry.resource_id),
                "Resource log stream dropped",
                format!(
                    "Resource {} overrides the workspace log stream with setting: drop.",
                    entry.resource_id
                ),
                "Render GET /v1/logs/streams/resource",
            );
        }
    }
    let outcome = if dropped > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    ctx.finish(
        LOG_STREAM_CONFIGURED,
        Coverage::complete(),
        outcome,
        facts,
        format!(
            "Workspace log stream `{endpoint}` is configured for {} ({dropped} in-scope resources drop logs).",
            owner.name
        ),
    )
}

// =============================================================================
// Rule 16: render-environment-network-isolation
// =============================================================================
fn eval_environment_network_isolation(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.environments_error {
        facts.gap(
            "environments-error",
            SCOPE_PROJECTS_READ,
            error,
            "Render GET /v1/environments",
        );
        return ctx.finish(
            ENVIRONMENT_NETWORK_ISOLATION,
            Coverage::interrupted(!ctx.inputs.environments.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render project environments for network isolation check.".to_owned(),
        );
    }
    if ctx.inputs.environments.is_empty() {
        facts.push(
            "no-environments",
            "No project environments",
            "The Render workspace has no project environments configured.".to_owned(),
            "Render GET /v1/environments",
        );
        return ctx.finish(
            ENVIRONMENT_NETWORK_ISOLATION,
            Coverage::interrupted(false, CoverageReason::NotInUse),
            Outcome::InsufficientEvidence,
            facts,
            "No Render project environments exist.".to_owned(),
        );
    }
    let isolated_ids = ctx
        .params
        .isolated_environment_ids
        .as_deref()
        .unwrap_or_default();
    let existing_ids: BTreeSet<&str> = ctx
        .inputs
        .environments
        .iter()
        .map(|env| env.id.as_str())
        .collect();
    let unmatched_ids: Vec<&str> = isolated_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !existing_ids.contains(*id))
        .collect();
    let in_scope: Vec<&super::Environment> = if isolated_ids.is_empty() {
        ctx.inputs.environments.iter().collect()
    } else {
        let id_set: BTreeSet<&str> = isolated_ids.iter().map(String::as_str).collect();
        ctx.inputs
            .environments
            .iter()
            .filter(|env| id_set.contains(env.id.as_str()))
            .collect()
    };
    if in_scope.is_empty() {
        facts.push(
            "scope-unmatched",
            "No matching environments",
            "None of the configured isolatedEnvironmentIds exist in the workspace.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish(
            ENVIRONMENT_NETWORK_ISOLATION,
            Coverage::interrupted(true, CoverageReason::UnconfirmedRoster),
            Outcome::InsufficientEvidence,
            facts,
            "No Render environments matched isolatedEnvironmentIds.".to_owned(),
        );
    }
    let mut coverage = Coverage::complete();
    for missing_id in &unmatched_ids {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
        facts.push_undecided(
            format!("env-missing-{missing_id}"),
            "Configured isolated environment missing",
            format!(
                "Configured isolatedEnvironmentIds entry `{missing_id}` was not found in the workspace."
            ),
            "Open Compliance Render parameters",
        );
    }
    let all_isolated = in_scope
        .iter()
        .all(|env| env.network_isolation_enabled == Some(true));
    if all_isolated {
        for env in &in_scope {
            facts.push_pass(
                format!("env-{}", env.id),
                "Network isolation enabled",
                format!(
                    "{} ({}) has networkIsolationEnabled: true.",
                    env.name, env.id
                ),
                "Render GET /v1/environments",
            );
        }
        facts.push(
            "summary",
            "Network isolation summary",
            format!(
                "Checked {} matched Render project environments (all isolated; {} configured ID(s) not found).",
                in_scope.len(),
                unmatched_ids.len()
            ),
            "Render GET /v1/environments",
        );
        if unmatched_ids.is_empty() {
            return ctx.finish(
                ENVIRONMENT_NETWORK_ISOLATION,
                Coverage::complete(),
                Outcome::Passed,
                facts,
                format!(
                    "All {} in-scope Render project environments enable network isolation.",
                    in_scope.len()
                ),
            );
        }
        return ctx.finish(
            ENVIRONMENT_NETWORK_ISOLATION,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "{} configured isolatedEnvironmentIds entries were not found in the Render workspace.",
                unmatched_ids.len()
            ),
        );
    }
    let pro_plus_confirmed = ctx.inputs.plan.is_pro_or_higher()
        || ctx
            .inputs
            .environments
            .iter()
            .any(|env| env.network_isolation_enabled == Some(true));
    let is_hobby = ctx.inputs.plan == Plan::Hobby
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace);
    if is_hobby || !pro_plus_confirmed {
        coverage = coverage.and(true, CoverageReason::OutOfLicence);
        facts.push(
            "plan-gate",
            "Network isolation requires Pro, Scale, or Enterprise",
            format!(
                "Cross-environment network isolation requires a Pro, Scale, or Enterprise workspace plan (declared plan: {}).",
                ctx.inputs.plan.label()
            ),
            "Render GET /v1/environments",
        );
        return ctx.finish(
            ENVIRONMENT_NETWORK_ISOLATION,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Cross-environment network isolation requires a confirmed Pro, Scale, or Enterprise plan."
                .to_owned(),
        );
    }
    let mut failed: usize = 0;
    let mut unknown: usize = 0;
    for env in &in_scope {
        match env.network_isolation_enabled {
            Some(true) => facts.push_pass(
                format!("env-{}", env.id),
                "Network isolation enabled",
                format!(
                    "{} ({}) has networkIsolationEnabled: true.",
                    env.name, env.id
                ),
                "Render GET /v1/environments",
            ),
            Some(false) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("environment", &env.id, Some(&env.name)),
                    format!("env-{}", env.id),
                    "Network isolation disabled",
                    format!(
                        "{} ({}) has networkIsolationEnabled: false.",
                        env.name, env.id
                    ),
                    "Render GET /v1/environments",
                );
            }
            None => {
                unknown = unknown.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("env-{}", env.id),
                    "Network isolation absent",
                    format!("{} ({}) omitted networkIsolationEnabled.", env.name, env.id),
                    "Render GET /v1/environments",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Network isolation summary",
        format!(
            "Checked {} Render project environments: {failed} disabled, {unknown} unknown, {} configured ID(s) not found.",
            in_scope.len(),
            unmatched_ids.len()
        ),
        "Render GET /v1/environments",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if unknown > 0 || !unmatched_ids.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        ENVIRONMENT_NETWORK_ISOLATION,
        coverage,
        outcome,
        facts,
        format!(
            "Checked network isolation on {} Render project environments ({failed} disabled, {unknown} unknown).",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 17: render-public-services-approved
// =============================================================================
fn eval_public_services_approved(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.services_error {
        facts.gap(
            "services-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/services",
        );
        return ctx.finish(
            PUBLIC_SERVICES_APPROVED,
            Coverage::interrupted(!ctx.inputs.services.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render services to verify approved public services.".to_owned(),
        );
    }
    let Some(approved_list) = ctx.params.approved_public_service_ids.as_deref() else {
        facts.push(
            "approved-unset",
            "Parameter not set",
            "approvedPublicServiceIds is not configured, so intentional public exposure cannot be distinguished from unintended exposure.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            PUBLIC_SERVICES_APPROVED,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "approvedPublicServiceIds is not configured.".to_owned(),
            &["Approved public service IDs"],
        );
    };
    let approved: BTreeSet<&str> = approved_list.iter().map(String::as_str).collect();
    let public_services: Vec<&super::Service> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && (svc.service_type.eq_ignore_ascii_case("web_service")
                    || svc.service_type.eq_ignore_ascii_case("static_site"))
        })
        .collect();
    let active_services = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| svc.is_active())
        .count();
    let mut unapproved: usize = 0;
    for svc in &public_services {
        if approved.contains(svc.id.as_str()) {
            facts.push_pass(
                format!("svc-{}", svc.id),
                "Approved public service",
                format!(
                    "{} ({}, {}) is in approvedPublicServiceIds.",
                    svc.name, svc.id, svc.service_type
                ),
                "Render GET /v1/services",
            );
        } else {
            unapproved = unapproved.saturating_add(1);
            facts.push_fail(
                ("service", &svc.id, Some(&svc.name)),
                format!("svc-{}", svc.id),
                "Unapproved internet-facing service",
                format!(
                    "{} ({}, {}) is internet-facing and not in approvedPublicServiceIds.",
                    svc.name, svc.id, svc.service_type
                ),
                "Render GET /v1/services",
            );
        }
    }
    facts.push(
        "summary",
        "Public service inventory summary",
        format!(
            "Checked {} active internet-facing services: {unapproved} unapproved.",
            public_services.len()
        ),
        "Render GET /v1/services",
    );
    let outcome = if unapproved > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(active_services)
    };
    ctx.finish(
        PUBLIC_SERVICES_APPROVED,
        Coverage::complete(),
        outcome,
        facts,
        format!(
            "Checked {} active internet-facing Render services ({unapproved} unapproved).",
            public_services.len()
        ),
    )
}

// =============================================================================
// Rule 18: render-custom-domains-verified
// =============================================================================
fn eval_custom_domains_verified(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.services_error {
        facts.gap(
            "services-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/services",
        );
        return ctx.finish(
            CUSTOM_DOMAINS_VERIFIED,
            Coverage::interrupted(!ctx.inputs.services.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render services to inspect custom domains.".to_owned(),
        );
    }
    let web_services: Vec<&super::Service> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && (svc.service_type.eq_ignore_ascii_case("web_service")
                    || svc.service_type.eq_ignore_ascii_case("static_site"))
        })
        .collect();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = 0;
    let mut total_domains: usize = 0;
    for svc in &web_services {
        let Some(read) = ctx.inputs.service_custom_domains.get(&svc.id) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            facts.push_undecided(
                format!("svc-domains-{}", svc.id),
                "Custom domains not collected",
                format!(
                    "Custom domains were not collected for {} ({}).",
                    svc.name, svc.id
                ),
                "Render GET /v1/services/{serviceId}/custom-domains",
            );
            continue;
        };
        if let Some(error) = read.error {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, coverage_reason(error));
            facts.item_gap(
                &format!("svc-domains-{}", svc.id),
                SCOPE_SERVICES_READ,
                error,
                "Render GET /v1/services/{serviceId}/custom-domains",
            );
            continue;
        }
        for domain in &read.domains {
            total_domains = total_domains.saturating_add(1);
            match domain.verification_status.as_deref() {
                Some(status) if status.eq_ignore_ascii_case("verified") => facts.push_pass(
                    format!("domain-{}-{}", svc.id, domain.id),
                    "Verified custom domain",
                    format!(
                        "{} on {} ({}) has verificationStatus: verified.",
                        domain.name, svc.name, svc.id
                    ),
                    "Render GET /v1/services/{serviceId}/custom-domains",
                ),
                Some(status) if status.eq_ignore_ascii_case("unverified") => {
                    let within_grace = ctx
                        .params
                        .verification_grace_hours
                        .zip(domain.created_at)
                        .is_some_and(|(grace, created)| {
                            hours_delta(grace).is_none_or(|delta| {
                                elapsed_less_than(created, ctx.finished_at, delta)
                            })
                        });
                    if within_grace {
                        facts.push_pass(
                            format!("domain-{}-{}", svc.id, domain.id),
                            "Unverified domain within grace",
                            format!(
                                "{} on {} ({}) is unverified within verificationGraceHours.",
                                domain.name, svc.name, svc.id
                            ),
                            "Render GET /v1/services/{serviceId}/custom-domains",
                        );
                    } else {
                        failed = failed.saturating_add(1);
                        facts.push_fail(
                            ("custom-domain", &domain.id, Some(&domain.name)),
                            format!("domain-{}-{}", svc.id, domain.id),
                            "Unverified custom domain",
                            format!(
                                "{} on {} ({}) has verificationStatus: unverified.",
                                domain.name, svc.name, svc.id
                            ),
                            "Render GET /v1/services/{serviceId}/custom-domains",
                        );
                    }
                }
                other => {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_undecided(
                        format!("domain-{}-{}", svc.id, domain.id),
                        "Custom domain verification status absent",
                        format!(
                            "{} on {} ({}) reported missing or unknown verificationStatus ({:?}).",
                            domain.name, svc.name, svc.id, other
                        ),
                        "Render GET /v1/services/{serviceId}/custom-domains",
                    );
                }
            }
        }
    }
    facts.push(
        "summary",
        "Custom domains summary",
        format!(
            "Checked {total_domains} custom domains across {} active web/static services: {failed} unverified, {undecided} undecided.",
            web_services.len()
        ),
        "Render GET /v1/services/{serviceId}/custom-domains",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(total_domains)
    };
    ctx.finish(
        CUSTOM_DOMAINS_VERIFIED,
        coverage,
        outcome,
        facts,
        format!(
            "Checked {total_domains} custom domains on {} active Render services ({failed} unverified).",
            web_services.len()
        ),
    )
}

// =============================================================================
// Rule 19: render-postgres-high-availability
// =============================================================================
fn eval_postgres_high_availability(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.postgres_error {
        facts.gap(
            "postgres-error",
            SCOPE_POSTGRES_READ,
            error,
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            POSTGRES_HIGH_AVAILABILITY,
            Coverage::interrupted(!ctx.inputs.postgres.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Postgres instances for High Availability check.".to_owned(),
        );
    }
    let prod_envs: BTreeSet<&str> = ctx
        .params
        .production_environment_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let in_scope: Vec<&super::PostgresInstance> = ctx
        .inputs
        .postgres
        .iter()
        .filter(|pg| {
            pg.is_active()
                && pg.is_primary()
                && (prod_envs.is_empty()
                    || pg
                        .environment_id
                        .as_deref()
                        .is_some_and(|env_id| prod_envs.contains(env_id)))
        })
        .collect();
    let mut coverage = Coverage::complete();
    // Production was named and no database belongs to it: a typo or a rebuilt environment.
    if in_scope.is_empty() && !prod_envs.is_empty() && !ctx.inputs.postgres.is_empty() {
        facts.push(
            "scope-unmatched",
            "Production scope matches no database",
            format!(
                "None of the {} Render Postgres instance(s) is in the configured production environments.",
                ctx.inputs.postgres.len()
            ),
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            POSTGRES_HIGH_AVAILABILITY,
            Coverage::interrupted(true, CoverageReason::UnconfirmedRoster),
            Outcome::InsufficientEvidence,
            facts,
            "No Render Postgres instance matches the configured production environments."
                .to_owned(),
        );
    }
    let mut failed: usize = 0;
    let mut plan_gated: usize = 0;
    let mut unknown: usize = 0;
    for pg in &in_scope {
        if pg.high_availability_enabled == Some(true) {
            facts.push_pass(
                format!("pg-{}", pg.id),
                "High Availability enabled",
                format!(
                    "{} ({}, plan: {}, version: {}) has highAvailabilityEnabled: true.",
                    pg.name,
                    pg.id,
                    pg.plan.as_deref().unwrap_or("unknown"),
                    pg.version.as_deref().unwrap_or("unknown")
                ),
                "Render GET /v1/postgres",
            );
            continue;
        }
        match postgres_ha_eligible(pg.plan.as_deref(), pg.version.as_deref()) {
            Some(true) => match pg.high_availability_enabled {
                Some(false) => {
                    failed = failed.saturating_add(1);
                    facts.push_fail(
                        ("postgres", &pg.id, Some(&pg.name)),
                        format!("pg-{}", pg.id),
                        "High Availability disabled on eligible database",
                        format!(
                            "{} ({}, plan: {}, version: {}) is HA-eligible but has highAvailabilityEnabled: false.",
                            pg.name,
                            pg.id,
                            pg.plan.as_deref().unwrap_or("unknown"),
                            pg.version.as_deref().unwrap_or("unknown")
                        ),
                        "Render GET /v1/postgres",
                    );
                }
                _ => {
                    unknown = unknown.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_undecided(
                        format!("pg-{}", pg.id),
                        "High Availability status absent",
                        format!("{} ({}) omitted highAvailabilityEnabled.", pg.name, pg.id),
                        "Render GET /v1/postgres",
                    );
                }
            },
            Some(false) | None => {
                plan_gated = plan_gated.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_undecided(
                    format!("pg-{}", pg.id),
                    "Database plan/version ineligible for High Availability",
                    format!(
                        "{} ({}, plan: {}, version: {}) cannot confirm HA eligibility (requires >= 1 CPU paid plan and PostgreSQL >= 13).",
                        pg.name,
                        pg.id,
                        pg.plan.as_deref().unwrap_or("unknown"),
                        pg.version.as_deref().unwrap_or("unknown")
                    ),
                    "Render GET /v1/postgres",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Postgres High Availability summary",
        format!(
            "Checked {} active primary Postgres instances in scope: {failed} HA-disabled, {plan_gated} plan/version-gated, {unknown} unknown.",
            in_scope.len()
        ),
        "Render GET /v1/postgres",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if plan_gated > 0 || unknown > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(in_scope.len())
    };
    ctx.finish(
        POSTGRES_HIGH_AVAILABILITY,
        coverage,
        outcome,
        facts,
        format!(
            "Checked High Availability on {} active primary Render Postgres instances ({failed} disabled, {plan_gated} plan-gated).",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 20: render-disks-snapshots-recent
// =============================================================================
fn eval_disks_snapshots_recent(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.disks_error {
        facts.gap(
            "disks-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/disks",
        );
        return ctx.finish(
            DISKS_SNAPSHOTS_RECENT,
            Coverage::interrupted(!ctx.inputs.disks.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render persistent disks.".to_owned(),
        );
    }
    let suspended_services: BTreeSet<&str> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| !svc.is_active())
        .map(|svc| svc.id.as_str())
        .collect();
    let active_disks: Vec<&super::Disk> = ctx
        .inputs
        .disks
        .iter()
        .filter(|disk| {
            disk.service_id
                .as_deref()
                .is_none_or(|svc_id| !suspended_services.contains(svc_id))
        })
        .collect();
    if active_disks.is_empty() {
        let disk_capable_services: Vec<&super::Service> = ctx
            .inputs
            .services
            .iter()
            .filter(|svc| {
                svc.is_active()
                    && (svc.service_type.eq_ignore_ascii_case("web_service")
                        || svc.service_type.eq_ignore_ascii_case("private_service")
                        || svc.service_type.eq_ignore_ascii_case("background_worker"))
            })
            .collect();
        let all_free = !disk_capable_services.is_empty()
            && disk_capable_services.iter().all(|svc| {
                svc.plan
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case("free"))
            });
        if all_free {
            facts.push(
                "free-services-no-disks",
                "Persistent disks require paid compute plan",
                "All active disk-capable services run on the Free compute plan, which does not support persistent disks or automated snapshots.".to_owned(),
                "Render GET /v1/disks",
            );
            return ctx.finish(
                DISKS_SNAPSHOTS_RECENT,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                "Persistent disks and daily snapshots are unavailable on Free service compute plans."
                    .to_owned(),
            );
        }
        facts.push(
            "no-disks",
            "No persistent disks",
            "The workspace has zero active persistent disks.".to_owned(),
            "Render GET /v1/disks",
        );
        return ctx.finish(
            DISKS_SNAPSHOTS_RECENT,
            Coverage::complete(),
            Outcome::NotApplicable,
            facts,
            "Workspace has zero active Render persistent disks.".to_owned(),
        );
    }
    let max_age_hours = ctx
        .params
        .max_snapshot_age_hours
        .unwrap_or(DEFAULT_MAX_SNAPSHOT_AGE_HOURS);
    let max_age = hours_delta(max_age_hours);
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = 0;
    for disk in &active_disks {
        let Some(read) = ctx.inputs.disk_snapshots.get(&disk.id) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            facts.push_undecided(
                format!("disk-{}", disk.id),
                "Disk snapshots not collected",
                format!(
                    "Snapshots were not collected for disk {} ({}).",
                    disk.name, disk.id
                ),
                "Render GET /v1/disks/{diskId}/snapshots",
            );
            continue;
        };
        if let Some(error) = read.error {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, coverage_reason(error));
            facts.item_gap(
                &format!("disk-{}", disk.id),
                SCOPE_SERVICES_READ,
                error,
                "Render GET /v1/disks/{diskId}/snapshots",
            );
            continue;
        }
        let newest = read.snapshots.iter().filter_map(|s| s.created_at).max();
        let any_missing_timestamp = read.snapshots.iter().any(|s| s.created_at.is_none());
        let young_disk = disk.created_at.is_some_and(|created| {
            max_age.is_none_or(|delta| elapsed_less_than(created, ctx.finished_at, delta))
        });
        match newest {
            Some(at) if max_age.is_none_or(|delta| elapsed_within(at, ctx.finished_at, delta)) => {
                facts.push_pass(
                    format!("disk-{}", disk.id),
                    "Recent disk snapshot",
                    format!(
                        "Disk {} ({}) has {} snapshot(s); newest at {} (within {max_age_hours}h).",
                        disk.name,
                        disk.id,
                        read.snapshots.len(),
                        at.to_rfc3339()
                    ),
                    "Render GET /v1/disks/{diskId}/snapshots",
                );
            }
            _ if any_missing_timestamp => {
                // Source: https://api-docs.render.com/openapi/render-public-api-1.json
                // (DiskSnapshot has no required properties; absent createdAt leaves age undecided)
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("disk-{}", disk.id),
                    "Disk snapshot timestamp absent",
                    format!(
                        "Disk {} ({}) returned snapshot metadata omitting createdAt; snapshot freshness cannot be confirmed.",
                        disk.name, disk.id
                    ),
                    "Render GET /v1/disks/{diskId}/snapshots",
                );
            }
            _ if young_disk => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::TooEarly);
                facts.push_undecided(
                    format!("disk-{}", disk.id),
                    "New disk awaiting first snapshot",
                    format!(
                        "Disk {} ({}) is newer than {max_age_hours}h and has not yet produced its first automatic snapshot.",
                        disk.name, disk.id
                    ),
                    "Render GET /v1/disks/{diskId}/snapshots",
                );
            }
            Some(at) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("disk", &disk.id, Some(&disk.name)),
                    format!("disk-{}", disk.id),
                    "Stale disk snapshot",
                    format!(
                        "Disk {} ({}) newest snapshot at {} exceeds {max_age_hours}h.",
                        disk.name,
                        disk.id,
                        at.to_rfc3339()
                    ),
                    "Render GET /v1/disks/{diskId}/snapshots",
                );
            }
            None => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("disk", &disk.id, Some(&disk.name)),
                    format!("disk-{}", disk.id),
                    "Missing disk snapshots",
                    format!(
                        "Disk {} ({}) has zero snapshots and is older than {max_age_hours}h.",
                        disk.name, disk.id
                    ),
                    "Render GET /v1/disks/{diskId}/snapshots",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Persistent disk snapshots summary",
        format!(
            "Checked {} active persistent disks (max snapshot age {max_age_hours}h): {failed} stale/missing, {undecided} undecided.",
            active_disks.len()
        ),
        "Render GET /v1/disks/{diskId}/snapshots",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        DISKS_SNAPSHOTS_RECENT,
        coverage,
        outcome,
        facts,
        format!(
            "Checked automated snapshots for {} active Render persistent disks ({failed} stale/missing).",
            active_disks.len()
        ),
    )
}

// =============================================================================
// Rule 21: render-env-groups-scoped-to-environments
// =============================================================================
fn eval_env_groups_scoped(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.env_groups_error {
        facts.gap(
            "env-groups-error",
            SCOPE_ENV_GROUPS_READ,
            error,
            "Render GET /v1/env-groups",
        );
        return ctx.finish(
            ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
            Coverage::interrupted(!ctx.inputs.env_groups.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render environment group metadata.".to_owned(),
        );
    }
    if let Some(error) = ctx.inputs.environments_error {
        facts.gap(
            "environments-error",
            SCOPE_PROJECTS_READ,
            error,
            "Render GET /v1/environments",
        );
        return ctx.finish(
            ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
            Coverage::interrupted(!ctx.inputs.environments.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render project environments to verify env group scoping.".to_owned(),
        );
    }
    if ctx.inputs.environments.is_empty() {
        facts.push(
            "no-environments",
            "No project environments",
            "Workspace has zero project environments configured.".to_owned(),
            "Render GET /v1/environments",
        );
        return ctx.finish(
            ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
            Coverage::interrupted(false, CoverageReason::NotInUse),
            Outcome::InsufficientEvidence,
            facts,
            "Workspace has zero project environments to scope environment groups to.".to_owned(),
        );
    }
    let approved_global: BTreeSet<&str> = ctx
        .params
        .approved_global_env_group_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let mut unscoped: usize = 0;
    for group in &ctx.inputs.env_groups {
        if approved_global.contains(group.id.as_str()) {
            facts.push_pass(
                format!("evg-{}", group.id),
                "Approved global environment group",
                format!(
                    "{} ({}) is exempted via approvedGlobalEnvGroupIds.",
                    group.name, group.id
                ),
                "Open Compliance Render parameters",
            );
            continue;
        }
        let env_id = group
            .environment_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty());
        match env_id {
            Some(env_id) => facts.push_pass(
                format!("evg-{}", group.id),
                "Scoped environment group",
                format!(
                    "{} ({}) is scoped to environment {env_id} ({} linked services).",
                    group.name,
                    group.id,
                    group.service_links.len()
                ),
                "Render GET /v1/env-groups",
            ),
            None => {
                unscoped = unscoped.saturating_add(1);
                facts.push_fail(
                    ("env-group", &group.id, Some(&group.name)),
                    format!("evg-{}", group.id),
                    "Workspace-global environment group",
                    format!(
                        "{} ({}) has no environmentId and is shared workspace-wide ({} linked services).",
                        group.name,
                        group.id,
                        group.service_links.len()
                    ),
                    "Render GET /v1/env-groups",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Environment group scoping summary",
        format!(
            "Checked {} environment groups (metadata only): {unscoped} workspace-global.",
            ctx.inputs.env_groups.len()
        ),
        "Render GET /v1/env-groups",
    );
    let outcome = if unscoped > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(ctx.inputs.env_groups.len())
    };
    ctx.finish(
        ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
        Coverage::complete(),
        outcome,
        facts,
        format!(
            "Checked environment scoping for {} Render environment groups ({unscoped} unscoped).",
            ctx.inputs.env_groups.len()
        ),
    )
}

// =============================================================================
// Rule 22: render-key-value-supported-engine
// =============================================================================
fn eval_key_value_supported_engine(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.key_value_error {
        facts.gap(
            "kv-error",
            SCOPE_KEY_VALUE_READ,
            error,
            "Render GET /v1/key-value",
        );
        return ctx.finish(
            KEY_VALUE_SUPPORTED_ENGINE,
            Coverage::interrupted(!ctx.inputs.key_value.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Key Value instances to check engine versions.".to_owned(),
        );
    }
    let min_major = ctx
        .params
        .minimum_key_value_major_version
        .unwrap_or(DEFAULT_MIN_KEY_VALUE_MAJOR_VERSION);
    let active: Vec<&super::KeyValueInstance> = ctx
        .inputs
        .key_value
        .iter()
        .filter(|kv| kv.is_active())
        .collect();
    let mut failed: usize = 0;
    let mut unknown: usize = 0;
    for kv in &active {
        match kv.version.as_deref().and_then(parse_major_version) {
            Some(major) if major >= min_major => facts.push_pass(
                format!("kv-{}", kv.id),
                "Supported Key Value engine",
                format!(
                    "{} ({}) runs version `{}` (major {major} >= {min_major}).",
                    kv.name,
                    kv.id,
                    kv.version.as_deref().unwrap_or_default()
                ),
                "Render GET /v1/key-value",
            ),
            Some(major) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("key-value", &kv.id, Some(&kv.name)),
                    format!("kv-{}", kv.id),
                    "Legacy Key Value engine",
                    format!(
                        "{} ({}) runs unsupported version `{}` (major {major} < {min_major}).",
                        kv.name,
                        kv.id,
                        kv.version.as_deref().unwrap_or_default()
                    ),
                    "Render GET /v1/key-value",
                );
            }
            None => {
                unknown = unknown.saturating_add(1);
                facts.push_undecided(
                    format!("kv-{}", kv.id),
                    "Key Value version missing",
                    format!(
                        "{} ({}) reported missing or unparseable version ({:?}).",
                        kv.name, kv.id, kv.version
                    ),
                    "Render GET /v1/key-value",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Key Value engine summary",
        format!(
            "Checked {} active Key Value instances against minimum major version {min_major}: {failed} legacy, {unknown} unknown.",
            active.len()
        ),
        "Render GET /v1/key-value",
    );
    let coverage = if unknown > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if unknown > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(active.len())
    };
    ctx.finish(
        KEY_VALUE_SUPPORTED_ENGINE,
        coverage,
        outcome,
        facts,
        format!(
            "Checked engine versions (>= {min_major}) on {} active Render Key Value instances ({failed} legacy).",
            active.len()
        ),
    )
}

// =============================================================================
// Rule 23: render-services-deploy-after-ci-or-manual
// =============================================================================
fn eval_services_deploy_after_ci(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.services_error {
        facts.gap(
            "services-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/services",
        );
        return ctx.finish(
            SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
            Coverage::interrupted(!ctx.inputs.services.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render services to inspect auto-deploy triggers.".to_owned(),
        );
    }
    let git_services: Vec<&super::Service> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && svc
                    .repo
                    .as_deref()
                    .is_some_and(|repo| !repo.trim().is_empty())
        })
        .collect();
    let prod_envs: BTreeSet<&str> = ctx
        .params
        .production_environment_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let prod_svcs: BTreeSet<&str> = ctx
        .params
        .production_service_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let distinct_envs: BTreeSet<&str> = ctx
        .inputs
        .environments
        .iter()
        .map(|env| env.id.as_str())
        .chain(
            git_services
                .iter()
                .filter_map(|svc| svc.environment_id.as_deref()),
        )
        .collect();
    if prod_envs.is_empty() && prod_svcs.is_empty() && distinct_envs.len() > 1 {
        facts.push(
            "prod-scope-ambiguous",
            "Production scope not configured",
            format!(
                "Found {} project environments; configure productionEnvironmentIds or productionServiceIds to distinguish production services from staging/dev.",
                distinct_envs.len()
            ),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "Multiple Render environments exist and no production scope is configured.".to_owned(),
            &["Production environment IDs", "Production service IDs"],
        );
    }
    let git_service_count = git_services.len();
    let in_scope: Vec<&super::Service> = if prod_envs.is_empty() && prod_svcs.is_empty() {
        git_services
    } else {
        git_services
            .into_iter()
            .filter(|svc| {
                prod_svcs.contains(svc.id.as_str())
                    || svc
                        .environment_id
                        .as_deref()
                        .is_some_and(|env_id| prod_envs.contains(env_id))
            })
            .collect()
    };
    // Production was named and no service belongs to it: a typo or a rebuilt service. Production
    // that runs from images only does belong to it, and has nothing to deploy from a branch.
    let production_runs_from_images = ctx.inputs.services.iter().any(|svc| {
        svc.is_active()
            && (prod_svcs.contains(svc.id.as_str())
                || svc
                    .environment_id
                    .as_deref()
                    .is_some_and(|env_id| prod_envs.contains(env_id)))
    });
    if in_scope.is_empty() && git_service_count > 0 && !production_runs_from_images {
        facts.push(
            "scope-unmatched",
            "Production scope matches no service",
            format!(
                "None of the {git_service_count} Git-backed Render service(s) is in the configured production scope."
            ),
            "Render GET /v1/services",
        );
        return ctx.finish(
            SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
            Coverage::interrupted(true, CoverageReason::UnconfirmedRoster),
            Outcome::InsufficientEvidence,
            facts,
            "No Render service matches the configured production scope.".to_owned(),
        );
    }
    let mut failed: usize = 0;
    let mut unknown: usize = 0;
    for svc in &in_scope {
        let verdict = match svc.auto_deploy_trigger.as_deref() {
            Some(t) if t.eq_ignore_ascii_case("checksPass") || t.eq_ignore_ascii_case("off") => {
                Some(true)
            }
            Some(t) if t.eq_ignore_ascii_case("commit") => Some(false),
            None => match svc.auto_deploy.as_deref() {
                Some(d) if d.eq_ignore_ascii_case("no") => Some(true),
                Some(d) if d.eq_ignore_ascii_case("yes") => Some(false),
                _ => None,
            },
            Some(_) => None,
        };
        match verdict {
            Some(true) => facts.push_pass(
                format!("svc-{}", svc.id),
                "CI-gated or manual deploy",
                format!(
                    "{} ({}) has autoDeployTrigger: {:?}, autoDeploy: {:?}.",
                    svc.name, svc.id, svc.auto_deploy_trigger, svc.auto_deploy
                ),
                "Render GET /v1/services",
            ),
            Some(false) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("service", &svc.id, Some(&svc.name)),
                    format!("svc-{}", svc.id),
                    "Auto-deploys on raw commit",
                    format!(
                        "{} ({}, branch: {}) auto-deploys on raw commit (autoDeployTrigger: {:?}, autoDeploy: {:?}).",
                        svc.name,
                        svc.id,
                        svc.branch.as_deref().unwrap_or("default"),
                        svc.auto_deploy_trigger,
                        svc.auto_deploy
                    ),
                    "Render GET /v1/services",
                );
            }
            None => {
                unknown = unknown.saturating_add(1);
                facts.push_undecided(
                    format!("svc-{}", svc.id),
                    "Deploy trigger unknown",
                    format!(
                        "{} ({}) omitted autoDeployTrigger and autoDeploy.",
                        svc.name, svc.id
                    ),
                    "Render GET /v1/services",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Auto-deploy trigger summary",
        format!(
            "Checked {} Git-backed production services: {failed} deploy on raw commit, {unknown} unknown.",
            in_scope.len()
        ),
        "Render GET /v1/services",
    );
    let coverage = if unknown > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if unknown > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(in_scope.len())
    };
    ctx.finish(
        SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
        coverage,
        outcome,
        facts,
        format!(
            "Checked auto-deploy triggers on {} Git-backed Render services ({failed} deploy on raw commit).",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 24: render-web-services-ip-allowlist-restricted
// =============================================================================
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LevelInboundState {
    /// Non-empty `ipAllowList` where every entry parses as a valid non-`/0` IPv4 or IPv6 CIDR.
    RestrictedExplicit,
    /// Explicitly present empty `ipAllowList: []` (blocks all inbound traffic on Scale/Enterprise;
    /// does not by itself confirm Scale/Enterprise entitlement when `plan == Plan::Unknown`).
    RestrictedEmpty,
    /// Explicitly present `ipAllowList` containing an unrestricted CIDR (`0.0.0.0/0` or `::/0`).
    Unrestricted,
    /// `ipAllowList` was omitted (`None`), contained a blank/unparseable CIDR with no `/0` rule,
    /// or the referenced environment was absent from the collected environments list.
    Omitted,
}

impl LevelInboundState {
    fn label(self) -> &'static str {
        match self {
            Self::RestrictedExplicit => "restricted (explicit CIDRs)",
            Self::RestrictedEmpty => "restricted (empty allow list)",
            Self::Unrestricted => "unrestricted",
            Self::Omitted => "omitted or unparseable",
        }
    }
}

fn level_restricts_inbound_v1(list: Option<&[super::CidrEntry]>) -> bool {
    match list {
        None => false,
        Some(entries) => !entries
            .iter()
            .any(|entry| is_unrestricted_cidr_v1(&entry.cidr_block)),
    }
}

fn has_non_default_web_ip_rules_v1(inputs: &Inputs) -> bool {
    let owner_has = inputs
        .owner
        .as_ref()
        .is_some_and(|o| level_restricts_inbound_v1(o.ip_allow_list.as_deref()));
    let env_has = inputs
        .environments
        .iter()
        .any(|e| level_restricts_inbound_v1(e.ip_allow_list.as_deref()));
    let svc_has = inputs.services.iter().any(|s| {
        (s.service_type.eq_ignore_ascii_case("web_service")
            || s.service_type.eq_ignore_ascii_case("static_site"))
            && level_restricts_inbound_v1(s.ip_allow_list.as_deref())
    });
    owner_has || env_has || svc_has
}

fn level_inbound_state(list: Option<&[super::CidrEntry]>) -> LevelInboundState {
    match list {
        None => LevelInboundState::Omitted,
        Some([]) => LevelInboundState::RestrictedEmpty,
        Some(entries) => {
            if entries
                .iter()
                .any(|e| is_unrestricted_cidr_v2(&e.cidr_block))
            {
                LevelInboundState::Unrestricted
            } else if entries.iter().all(|e| is_valid_cidr(&e.cidr_block)) {
                LevelInboundState::RestrictedExplicit
            } else {
                LevelInboundState::Omitted
            }
        }
    }
}

fn has_non_default_web_ip_rules(inputs: &Inputs) -> bool {
    let owner_has = inputs.owner.as_ref().is_some_and(|o| {
        level_inbound_state(o.ip_allow_list.as_deref()) == LevelInboundState::RestrictedExplicit
    });
    let env_has = inputs.environments.iter().any(|e| {
        level_inbound_state(e.ip_allow_list.as_deref()) == LevelInboundState::RestrictedExplicit
    });
    let svc_has = inputs.services.iter().any(|s| {
        (s.service_type.eq_ignore_ascii_case("web_service")
            || s.service_type.eq_ignore_ascii_case("static_site"))
            && level_inbound_state(s.ip_allow_list.as_deref())
                == LevelInboundState::RestrictedExplicit
    });
    owner_has || env_has || svc_has
}

fn eval_web_services_ip_allowlist(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        WEB_SERVICES_IP_ALLOWLIST_RESTRICTED_V1
    } else {
        WEB_SERVICES_IP_ALLOWLIST_RESTRICTED
    };
    let mut facts = ctx.facts();
    if matches!(ctx.inputs.plan, Plan::Hobby | Plan::Pro)
        || ctx.inputs.owner.as_ref().is_some_and(is_personal_workspace)
    {
        facts.push(
            "plan-gate",
            "Inbound web IP rules require Scale or Enterprise",
            format!(
                "Web service, static site, environment, and workspace inbound IP rules require Scale or Enterprise (current plan: {}).",
                ctx.inputs.plan.label()
            ),
            SOURCE_API,
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(false, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            "Inbound IP allow lists for web services and static sites require Scale or Enterprise."
                .to_owned(),
        );
    }
    if let Some(error) = ctx.inputs.owner_error {
        facts.gap("owner-error", SCOPE_WORKSPACES_READ, error, SOURCE_API);
        return ctx.finish(
            rule,
            Coverage::interrupted(false, coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not read Render workspace IP rules.".to_owned(),
        );
    }
    if let Some(error) = ctx.inputs.environments_error {
        facts.gap(
            "environments-error",
            SCOPE_PROJECTS_READ,
            error,
            "Render GET /v1/environments",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.environments.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not read Render environment IP rules.".to_owned(),
        );
    }
    if let Some(error) = ctx.inputs.services_error {
        facts.gap(
            "services-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/services",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.services.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not read Render services for web inbound IP rules.".to_owned(),
        );
    }
    let restricted_svcs: BTreeSet<&str> = ctx
        .params
        .restricted_service_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let restricted_envs: BTreeSet<&str> = ctx
        .params
        .restricted_environment_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    if restricted_svcs.is_empty() && restricted_envs.is_empty() {
        facts.push(
            "scope-unset",
            "Parameters not set",
            "Configure restrictedServiceIds or restrictedEnvironmentIds to evaluate web inbound IP rules.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "Neither restrictedServiceIds nor restrictedEnvironmentIds is configured.".to_owned(),
            &["Restricted service IDs", "Restricted environment IDs"],
        );
    }
    let in_scope: Vec<&super::Service> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && (svc.service_type.eq_ignore_ascii_case("web_service")
                    || svc.service_type.eq_ignore_ascii_case("static_site"))
                && (restricted_svcs.contains(svc.id.as_str())
                    || svc
                        .environment_id
                        .as_deref()
                        .is_some_and(|env_id| restricted_envs.contains(env_id)))
        })
        .collect();
    if in_scope.is_empty() {
        facts.push(
            "scope-unmatched",
            "No matching restricted services",
            "No active web_service or static_site matched restrictedServiceIds or restrictedEnvironmentIds.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::UnconfirmedRoster),
            Outcome::InsufficientEvidence,
            facts,
            "No active Render web services matched configured restriction scope.".to_owned(),
        );
    }
    let env_map: BTreeMap<&str, &super::Environment> = ctx
        .inputs
        .environments
        .iter()
        .map(|env| (env.id.as_str(), env))
        .collect();
    if v1 {
        let owner_restricts = ctx
            .inputs
            .owner
            .as_ref()
            .is_some_and(|o| level_restricts_inbound_v1(o.ip_allow_list.as_deref()));
        let mut unrestricted: usize = 0;
        for svc in &in_scope {
            let env_restricts = svc
                .environment_id
                .as_deref()
                .and_then(|id| env_map.get(id))
                .is_some_and(|env| level_restricts_inbound_v1(env.ip_allow_list.as_deref()));
            let svc_restricts = level_restricts_inbound_v1(svc.ip_allow_list.as_deref());
            if owner_restricts || env_restricts || svc_restricts {
                facts.push_pass(
                    format!("svc-{}", svc.id),
                    "Inbound IP allow list enforced",
                    format!(
                        "{} ({}) is restricted by logical AND (workspace: {owner_restricts}, environment: {env_restricts}, service: {svc_restricts}).",
                        svc.name, svc.id
                    ),
                    "Render GET /v1/services",
                );
            } else {
                unrestricted = unrestricted.saturating_add(1);
                facts.push_fail(
                    ("service", &svc.id, Some(&svc.name)),
                    format!("svc-{}", svc.id),
                    "Unrestricted inbound IP allow list",
                    format!(
                        "{} ({}) effectively allows 0.0.0.0/0 across workspace, environment, and service IP rules.",
                        svc.name, svc.id
                    ),
                    "Render GET /v1/services",
                );
            }
        }
        facts.push(
            "summary",
            "Web inbound IP allow list summary",
            format!(
                "Checked {} designated restricted web/static services: {unrestricted} effectively allow 0.0.0.0/0.",
                in_scope.len()
            ),
            "Render GET /v1/services",
        );
        if unrestricted == 0 {
            return ctx.finish(
                rule,
                Coverage::complete(),
                Outcome::Passed,
                facts,
                format!(
                    "All {} designated restricted Render web/static services enforce inbound IP allow lists.",
                    in_scope.len()
                ),
            );
        }
        let scale_confirmed =
            ctx.inputs.plan.is_scale_or_higher() || has_non_default_web_ip_rules_v1(ctx.inputs);
        if !scale_confirmed {
            facts.push(
                "plan-unconfirmed",
                "Scale/Enterprise plan unconfirmed",
                "Workspace plan is not confirmed as Scale or Enterprise, and no non-default web/environment/workspace IP allow list rules were observed.".to_owned(),
                SOURCE_API,
            );
            return ctx.finish(
                rule,
                Coverage::interrupted(true, CoverageReason::OutOfLicence),
                Outcome::InsufficientEvidence,
                facts,
                "Scale or Enterprise plan entitlement could not be confirmed for web inbound IP rules."
                    .to_owned(),
            );
        }
        return ctx.finish(
            rule,
            Coverage::complete(),
            Outcome::Failed,
            facts,
            format!(
                "{unrestricted} of {} designated restricted Render web/static services effectively permit 0.0.0.0/0.",
                in_scope.len()
            ),
        );
    }
    let scale_confirmed =
        ctx.inputs.plan.is_scale_or_higher() || has_non_default_web_ip_rules(ctx.inputs);
    let owner_state = ctx
        .inputs
        .owner
        .as_ref()
        .map_or(LevelInboundState::Omitted, |o| {
            level_inbound_state(o.ip_allow_list.as_deref())
        });
    let level_restricts = |state: LevelInboundState| -> bool {
        state == LevelInboundState::RestrictedExplicit
            || (scale_confirmed && state == LevelInboundState::RestrictedEmpty)
    };
    let mut unrestricted: usize = 0;
    let mut undecided: usize = 0;
    for svc in &in_scope {
        let env_state: Option<LevelInboundState> = svc.environment_id.as_deref().map(|id| {
            env_map.get(id).map_or(LevelInboundState::Omitted, |env| {
                level_inbound_state(env.ip_allow_list.as_deref())
            })
        });
        let svc_state = level_inbound_state(svc.ip_allow_list.as_deref());
        let env_label = env_state.map_or("n/a", LevelInboundState::label);
        let applicable_levels = [Some(owner_state), env_state, Some(svc_state)];
        if applicable_levels.into_iter().flatten().any(level_restricts) {
            facts.push_pass(
                format!("svc-{}", svc.id),
                "Inbound IP allow list enforced",
                format!(
                    "{} ({}) is restricted by logical AND (workspace: {}, environment: {env_label}, service: {}).",
                    svc.name,
                    svc.id,
                    owner_state.label(),
                    svc_state.label(),
                ),
                "Render GET /v1/services",
            );
        } else if applicable_levels
            .into_iter()
            .flatten()
            .all(|state| state == LevelInboundState::Unrestricted)
        {
            unrestricted = unrestricted.saturating_add(1);
            if scale_confirmed {
                facts.push_fail(
                    ("service", &svc.id, Some(&svc.name)),
                    format!("svc-{}", svc.id),
                    "Unrestricted inbound IP allow list",
                    format!(
                        "{} ({}) explicitly allows unrestricted inbound traffic (0.0.0.0/0 or ::/0) across all applicable levels (workspace: {}, environment: {env_label}, service: {}).",
                        svc.name,
                        svc.id,
                        owner_state.label(),
                        svc_state.label(),
                    ),
                    "Render GET /v1/services",
                );
            } else {
                facts.push_undecided(
                    format!("svc-{}", svc.id),
                    "Unrestricted inbound IP allow list (plan unconfirmed)",
                    format!(
                        "{} ({}) reports unrestricted inbound IP rules across applicable levels (workspace: {}, environment: {env_label}, service: {}), and Scale/Enterprise plan entitlement is unconfirmed.",
                        svc.name,
                        svc.id,
                        owner_state.label(),
                        svc_state.label(),
                    ),
                    "Render GET /v1/services",
                );
            }
        } else {
            undecided = undecided.saturating_add(1);
            let label = if scale_confirmed {
                "Inbound IP allow list omitted or unparseable"
            } else {
                "Inbound IP allow list unconfirmed"
            };
            facts.push_undecided(
                format!("svc-{}", svc.id),
                label,
                format!(
                    "{} ({}) has no confirmed restricting IP rule across applicable levels (workspace: {}, environment: {env_label}, service: {}).",
                    svc.name,
                    svc.id,
                    owner_state.label(),
                    svc_state.label(),
                ),
                "Render GET /v1/services",
            );
        }
    }
    facts.push(
        "summary",
        "Web inbound IP allow list summary",
        format!(
            "Checked {} designated restricted web/static services: {unrestricted} explicitly unrestricted across all applicable levels, {undecided} undecided.",
            in_scope.len()
        ),
        "Render GET /v1/services",
    );
    if unrestricted == 0 && undecided == 0 {
        return ctx.finish(
            rule,
            Coverage::complete(),
            Outcome::Passed,
            facts,
            format!(
                "All {} designated restricted Render web/static services enforce inbound IP allow lists.",
                in_scope.len()
            ),
        );
    }
    if !scale_confirmed {
        facts.push(
            "plan-unconfirmed",
            "Scale/Enterprise plan unconfirmed",
            "Workspace plan is not confirmed as Scale or Enterprise, and no explicit non-default CIDR allow list rules were observed across workspace, environments, or web/static services.".to_owned(),
            SOURCE_API,
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(true, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            "Scale or Enterprise plan entitlement could not be confirmed for web inbound IP rules."
                .to_owned(),
        );
    }
    let coverage = if undecided > 0 {
        Coverage::interrupted(true, CoverageReason::NotStated)
    } else {
        Coverage::complete()
    };
    if unrestricted > 0 {
        return ctx.finish(
            rule,
            coverage,
            Outcome::Failed,
            facts,
            format!(
                "{unrestricted} of {} designated restricted Render web/static services explicitly permit unrestricted inbound traffic across all applicable levels.",
                in_scope.len()
            ),
        );
    }
    ctx.finish(
        rule,
        coverage,
        Outcome::InsufficientEvidence,
        facts,
        format!(
            "Inbound IP allow lists were omitted or unparseable across applicable levels for {undecided} of {} designated restricted Render web/static services.",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 25: render-custom-domain-onrender-subdomain-disabled
// =============================================================================
fn eval_custom_domain_subdomain_disabled(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.services_error {
        facts.gap(
            "services-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/services",
        );
        return ctx.finish(
            CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED,
            Coverage::interrupted(!ctx.inputs.services.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render services to check onrender.com subdomain policies.".to_owned(),
        );
    }
    let excluded: BTreeSet<&str> = ctx
        .params
        .excluded_service_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let web_services: Vec<&super::Service> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && !excluded.contains(svc.id.as_str())
                && (svc.service_type.eq_ignore_ascii_case("web_service")
                    || svc.service_type.eq_ignore_ascii_case("static_site"))
        })
        .collect();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = 0;
    let mut checked_with_verified: usize = 0;
    for svc in &web_services {
        let Some(read) = ctx.inputs.service_custom_domains.get(&svc.id) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            facts.push_undecided(
                format!("svc-{}", svc.id),
                "Custom domains not collected",
                format!(
                    "Custom domains were not collected for {} ({}).",
                    svc.name, svc.id
                ),
                "Render GET /v1/services/{serviceId}/custom-domains",
            );
            continue;
        };
        if let Some(error) = read.error {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, coverage_reason(error));
            facts.item_gap(
                &format!("svc-{}", svc.id),
                SCOPE_SERVICES_READ,
                error,
                "Render GET /v1/services/{serviceId}/custom-domains",
            );
            continue;
        }
        let verified_domains: Vec<&str> = read
            .domains
            .iter()
            .filter(|d| {
                d.verification_status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("verified"))
            })
            .map(|d| d.name.as_str())
            .collect();
        if verified_domains.is_empty() {
            continue;
        }
        checked_with_verified = checked_with_verified.saturating_add(1);
        match svc.render_subdomain_policy.as_deref() {
            Some(policy) if policy.eq_ignore_ascii_case("disabled") => facts.push_pass(
                format!("svc-{}", svc.id),
                "onrender.com subdomain disabled",
                format!(
                    "{} ({}) disables onrender.com subdomain (verified domains: {}).",
                    svc.name,
                    svc.id,
                    verified_domains.join(", ")
                ),
                "Render GET /v1/services",
            ),
            Some(policy) if policy.eq_ignore_ascii_case("enabled") => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("service", &svc.id, Some(&svc.name)),
                    format!("svc-{}", svc.id),
                    "onrender.com subdomain still enabled",
                    format!(
                        "{} ({}) keeps onrender.com subdomain enabled alongside verified custom domain(s): {}.",
                        svc.name,
                        svc.id,
                        verified_domains.join(", ")
                    ),
                    "Render GET /v1/services",
                );
            }
            other => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("svc-{}", svc.id),
                    "Subdomain policy absent",
                    format!(
                        "{} ({}) reported missing or unknown renderSubdomainPolicy ({:?}).",
                        svc.name, svc.id, other
                    ),
                    "Render GET /v1/services",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Subdomain policy summary",
        format!(
            "Checked {checked_with_verified} active services with verified custom domains: {failed} still enable onrender.com, {undecided} undecided."
        ),
        "Render GET /v1/services",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(checked_with_verified)
    };
    ctx.finish(
        CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED,
        coverage,
        outcome,
        facts,
        format!(
            "Checked onrender.com subdomain policy on {checked_with_verified} Render services with verified custom domains ({failed} enabled)."
        ),
    )
}

// =============================================================================
// Rule 26: render-static-sites-hsts-header
// =============================================================================
fn eval_static_sites_hsts(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.services_error {
        facts.gap(
            "services-error",
            SCOPE_SERVICES_READ,
            error,
            "Render GET /v1/services",
        );
        return ctx.finish(
            STATIC_SITES_HSTS_HEADER,
            Coverage::interrupted(!ctx.inputs.services.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render static sites for HSTS header check.".to_owned(),
        );
    }
    let excluded: BTreeSet<&str> = ctx
        .params
        .excluded_static_site_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let static_sites: Vec<&super::Service> = ctx
        .inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && svc.service_type.eq_ignore_ascii_case("static_site")
                && !excluded.contains(svc.id.as_str())
        })
        .collect();
    if static_sites.is_empty() {
        facts.push(
            "no-static-sites",
            "No active static sites",
            "No active in-scope Render static sites exist.".to_owned(),
            "Render GET /v1/services",
        );
        return ctx.finish(
            STATIC_SITES_HSTS_HEADER,
            Coverage::complete(),
            Outcome::NotApplicable,
            facts,
            "Zero active Render static sites in scope.".to_owned(),
        );
    }
    let Some(min_max_age) = ctx.params.min_hsts_max_age_seconds else {
        facts.push(
            "min-hsts-unset",
            "Parameter not set",
            "minHstsMaxAgeSeconds is not configured, so static site HSTS max-age cannot be judged."
                .to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            STATIC_SITES_HSTS_HEADER,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "minHstsMaxAgeSeconds is not configured for static site HSTS verification.".to_owned(),
            &["Minimum HSTS max-age"],
        );
    };
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = 0;
    for site in &static_sites {
        let Some(read) = ctx.inputs.service_headers.get(&site.id) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            facts.push_undecided(
                format!("site-{}", site.id),
                "Headers not collected",
                format!(
                    "Response headers were not collected for {} ({}).",
                    site.name, site.id
                ),
                "Render GET /v1/services/{serviceId}/headers",
            );
            continue;
        };
        if let Some(error) = read.error {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, coverage_reason(error));
            facts.item_gap(
                &format!("site-{}", site.id),
                SCOPE_SERVICES_READ,
                error,
                "Render GET /v1/services/{serviceId}/headers",
            );
            continue;
        }
        let best_max_age = read
            .headers
            .iter()
            .filter(|hdr| {
                hdr.path.trim() == "/*"
                    && hdr
                        .name
                        .trim()
                        .eq_ignore_ascii_case("Strict-Transport-Security")
            })
            .filter_map(|hdr| parse_hsts_max_age(&hdr.value))
            .max();
        match best_max_age {
            Some(age) if age >= min_max_age => facts.push_pass(
                format!("site-{}", site.id),
                "HSTS header compliant",
                format!(
                    "{} ({}) sets Strict-Transport-Security on /* with max-age={age} (>= {min_max_age}).",
                    site.name, site.id
                ),
                "Render GET /v1/services/{serviceId}/headers",
            ),
            Some(age) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("service", &site.id, Some(&site.name)),
                    format!("site-{}", site.id),
                    "HSTS max-age too low",
                    format!(
                        "{} ({}) sets Strict-Transport-Security on /* with max-age={age} (< {min_max_age}).",
                        site.name, site.id
                    ),
                    "Render GET /v1/services/{serviceId}/headers",
                );
            }
            None => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("service", &site.id, Some(&site.name)),
                    format!("site-{}", site.id),
                    "HSTS header missing",
                    format!(
                        "{} ({}) has no Strict-Transport-Security header rule with valid max-age on path /*.",
                        site.name, site.id
                    ),
                    "Render GET /v1/services/{serviceId}/headers",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Static site HSTS summary",
        format!(
            "Checked {} active static sites (min max-age {min_max_age}s): {failed} non-compliant, {undecided} undecided.",
            static_sites.len()
        ),
        "Render GET /v1/services/{serviceId}/headers",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        STATIC_SITES_HSTS_HEADER,
        coverage,
        outcome,
        facts,
        format!(
            "Checked HSTS headers on {} active Render static sites ({failed} non-compliant).",
            static_sites.len()
        ),
    )
}

// =============================================================================
// Rule 27: render-key-value-persistence-enabled
// =============================================================================
fn eval_key_value_persistence(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.key_value_error {
        facts.gap(
            "kv-error",
            SCOPE_KEY_VALUE_READ,
            error,
            "Render GET /v1/key-value",
        );
        return ctx.finish(
            KEY_VALUE_PERSISTENCE_ENABLED,
            Coverage::interrupted(!ctx.inputs.key_value.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Key Value instances to check persistence.".to_owned(),
        );
    }
    let persistent_ids = ctx
        .params
        .persistent_key_value_ids
        .as_deref()
        .unwrap_or_default();
    if persistent_ids.is_empty() {
        facts.push(
            "ids-unset",
            "Parameter not set",
            "persistentKeyValueIds is not configured, so stateful queues cannot be distinguished from ephemeral caches.".to_owned(),
            "Open Compliance Render parameters",
        );
        return ctx.finish_with_blocking_settings(
            KEY_VALUE_PERSISTENCE_ENABLED,
            Coverage::interrupted(true, CoverageReason::SettingNotSet),
            Outcome::InsufficientEvidence,
            facts,
            "persistentKeyValueIds is not configured.".to_owned(),
            &["Persistent Key Value IDs"],
        );
    }
    let required_modes: Vec<String> = match ctx.params.required_persistence_modes.as_deref() {
        Some(modes) if !modes.is_empty() => modes.to_vec(),
        _ => DEFAULT_KV_PERSISTENCE_MODES
            .iter()
            .map(|mode| (*mode).to_owned())
            .collect(),
    };
    let kv_map: BTreeMap<&str, &super::KeyValueInstance> = ctx
        .inputs
        .key_value
        .iter()
        .map(|kv| (kv.id.as_str(), kv))
        .collect();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut plan_gated: usize = 0;
    let mut undecided: usize = 0;
    for id in persistent_ids {
        let Some(kv) = kv_map.get(id.as_str()) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_undecided(
                format!("kv-{id}"),
                "Designated Key Value instance missing",
                format!("Configured stateful Key Value ID `{id}` was not found in the workspace."),
                "Render GET /v1/key-value",
            );
            continue;
        };
        if kv
            .plan
            .as_deref()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("free"))
        {
            plan_gated = plan_gated.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_undecided(
                format!("kv-{}", kv.id),
                "Free Key Value plan (persistence unavailable)",
                format!(
                    "{} ({}) runs on the Free compute plan, which is in-memory only and does not support disk persistence.",
                    kv.name, kv.id
                ),
                "Render GET /v1/key-value",
            );
            continue;
        }
        match kv.persistence_mode.as_deref() {
            Some(mode)
                if required_modes
                    .iter()
                    .any(|req| req.eq_ignore_ascii_case(mode.trim())) =>
            {
                facts.push_pass(
                    format!("kv-{}", kv.id),
                    "Key Value persistence enabled",
                    format!(
                        "{} ({}) uses persistenceMode `{}` (maxmemoryPolicy: {:?}).",
                        kv.name, kv.id, mode, kv.maxmemory_policy
                    ),
                    "Render GET /v1/key-value",
                );
            }
            Some(mode) => {
                failed = failed.saturating_add(1);
                facts.push_fail(
                    ("key-value", &kv.id, Some(&kv.name)),
                    format!("kv-{}", kv.id),
                    "Key Value persistence disabled or unapproved",
                    format!(
                        "{} ({}) uses persistenceMode `{mode}`, outside required modes [{}].",
                        kv.name,
                        kv.id,
                        required_modes.join(", ")
                    ),
                    "Render GET /v1/key-value",
                );
            }
            None => {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_undecided(
                    format!("kv-{}", kv.id),
                    "Key Value persistenceMode absent",
                    format!("{} ({}) omitted options.persistenceMode.", kv.name, kv.id),
                    "Render GET /v1/key-value",
                );
            }
        }
    }
    facts.push(
        "summary",
        "Key Value persistence summary",
        format!(
            "Checked {} designated stateful Key Value instances: {failed} non-compliant, {plan_gated} Free-plan gated, {undecided} undecided.",
            persistent_ids.len()
        ),
        "Render GET /v1/key-value",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if plan_gated > 0 || undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    ctx.finish(
        KEY_VALUE_PERSISTENCE_ENABLED,
        coverage,
        outcome,
        facts,
        format!(
            "Checked disk persistence on {} designated Render Key Value instances ({failed} non-compliant, {plan_gated} plan-gated).",
            persistent_ids.len()
        ),
    )
}

// =============================================================================
// Rule 28: render-postgres-storage-autoscaling
// =============================================================================
fn eval_postgres_storage_autoscaling(ctx: &Context<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        POSTGRES_STORAGE_AUTOSCALING_V1
    } else {
        POSTGRES_STORAGE_AUTOSCALING
    };
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.postgres_error {
        facts.gap(
            "postgres-error",
            SCOPE_POSTGRES_READ,
            error,
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            rule,
            Coverage::interrupted(!ctx.inputs.postgres.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Postgres instances to check storage autoscaling.".to_owned(),
        );
    }
    let excluded: BTreeSet<&str> = ctx
        .params
        .excluded_postgres_ids
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let in_scope: Vec<&super::PostgresInstance> = ctx
        .inputs
        .postgres
        .iter()
        .filter(|pg| {
            pg.is_active() && (v1 || pg.is_primary()) && !excluded.contains(pg.id.as_str())
        })
        .collect();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut plan_gated: usize = 0;
    let mut unknown: usize = 0;
    for pg in &in_scope {
        if pg.disk_autoscaling_enabled == Some(true) {
            facts.push_pass(
                format!("pg-{}", pg.id),
                "Storage autoscaling enabled",
                format!(
                    "{} ({}, plan: {}, diskSizeGB: {:?}) has diskAutoscalingEnabled: true.",
                    pg.name,
                    pg.id,
                    pg.plan.as_deref().unwrap_or("unknown"),
                    pg.disk_size_gb
                ),
                "Render GET /v1/postgres",
            );
            continue;
        }
        match postgres_autoscaling_eligible(pg.plan.as_deref()) {
            Some(true) => match pg.disk_autoscaling_enabled {
                Some(false) => {
                    failed = failed.saturating_add(1);
                    facts.push_fail(
                        ("postgres", &pg.id, Some(&pg.name)),
                        format!("pg-{}", pg.id),
                        "Storage autoscaling disabled",
                        format!(
                            "{} ({}, flexible plan: {}) has diskAutoscalingEnabled: false.",
                            pg.name,
                            pg.id,
                            pg.plan.as_deref().unwrap_or("unknown")
                        ),
                        "Render GET /v1/postgres",
                    );
                }
                _ => {
                    unknown = unknown.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_undecided(
                        format!("pg-{}", pg.id),
                        "Storage autoscaling field absent",
                        format!("{} ({}) omitted diskAutoscalingEnabled.", pg.name, pg.id),
                        "Render GET /v1/postgres",
                    );
                }
            },
            Some(false) | None => {
                plan_gated = plan_gated.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_undecided(
                    format!("pg-{}", pg.id),
                    "Plan does not confirm flexible storage autoscaling",
                    format!(
                        "{} ({}, plan: {}) runs on Free, legacy fixed-storage, or unconfirmed custom plan where storage autoscaling is unavailable.",
                        pg.name,
                        pg.id,
                        pg.plan.as_deref().unwrap_or("unknown")
                    ),
                    "Render GET /v1/postgres",
                );
            }
        }
    }
    let scope_label = if v1 { "active" } else { "active primary" };
    facts.push(
        "summary",
        "Postgres storage autoscaling summary",
        format!(
            "Checked {} {scope_label} Postgres instances: {failed} disabled on flexible plans, {plan_gated} plan-gated, {unknown} unknown.",
            in_scope.len()
        ),
        "Render GET /v1/postgres",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if plan_gated > 0 || unknown > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(in_scope.len())
    };
    ctx.finish(
        rule,
        coverage,
        outcome,
        facts,
        format!(
            "Checked storage autoscaling on {} {scope_label} Render Postgres instances ({failed} disabled, {plan_gated} plan-gated).",
            in_scope.len()
        ),
    )
}

// =============================================================================
// Rule 29: render-postgres-credential-rotation
// =============================================================================
fn eval_postgres_credential_rotation(ctx: &Context<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    if let Some(error) = ctx.inputs.postgres_error {
        facts.gap(
            "postgres-error",
            SCOPE_POSTGRES_READ,
            error,
            "Render GET /v1/postgres",
        );
        return ctx.finish(
            POSTGRES_CREDENTIAL_ROTATION,
            Coverage::interrupted(!ctx.inputs.postgres.is_empty(), coverage_reason(error)),
            Outcome::InsufficientEvidence,
            facts,
            "Could not list Render Postgres instances for credential rotation check.".to_owned(),
        );
    }
    let max_age_days = ctx
        .params
        .max_credential_age_days
        .unwrap_or(DEFAULT_MAX_CREDENTIAL_AGE_DAYS);
    let max_age = days_delta(max_age_days);
    let primaries: Vec<&super::PostgresInstance> = ctx
        .inputs
        .postgres
        .iter()
        .filter(|pg| pg.is_active() && pg.is_primary())
        .collect();
    let mut coverage = Coverage::complete();
    let mut failed: usize = 0;
    let mut undecided: usize = 0;
    let mut missing_stale_grace = false;
    for pg in &primaries {
        let Some(read) = ctx.inputs.postgres_credentials.get(&pg.id) else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            facts.push_undecided(
                format!("pg-creds-{}", pg.id),
                "Credentials metadata not collected",
                format!(
                    "Credential metadata was not collected for {} ({}).",
                    pg.name, pg.id
                ),
                "Render GET /v1/postgres/{postgresId}/credentials",
            );
            continue;
        };
        if let Some(error) = read.error {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, coverage_reason(error));
            if error == SourceError::PermissionDenied {
                facts.push_undecided(
                    format!("pg-creds-{}", pg.id),
                    "Credential metadata endpoint denied (HTTP 403)",
                    format!(
                        "Render denied GET /v1/postgres/{}/credentials (HTTP 403) under `{SCOPE_POSTGRES_READ}`; other Postgres checks are unaffected. Open Compliance intentionally does not request credential/connection-string read permission because it exposes plaintext database passwords on /connection-info.",
                        pg.id
                    ),
                    "Render GET /v1/postgres/{postgresId}/credentials",
                );
            } else {
                facts.item_gap(
                    &format!("pg-creds-{}", pg.id),
                    SCOPE_POSTGRES_READ,
                    error,
                    "Render GET /v1/postgres/{postgresId}/credentials",
                );
            }
            continue;
        }
        let default_cred = read.credentials.iter().find(|c| c.is_default);
        let Some(default_cred) = default_cred else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_undecided(
                format!("pg-creds-{}", pg.id),
                "Default credential missing",
                format!(
                    "{} ({}) returned no default Render-managed credential.",
                    pg.name, pg.id
                ),
                "Render GET /v1/postgres/{postgresId}/credentials",
            );
            continue;
        };
        let Some(default_created) = default_cred.created_at else {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_undecided(
                format!("pg-creds-{}", pg.id),
                "Default credential createdAt absent",
                format!(
                    "{} ({}) default user `{}` omitted createdAt.",
                    pg.name, pg.id, default_cred.username
                ),
                "Render GET /v1/postgres/{postgresId}/credentials",
            );
            continue;
        };
        let age_days = ctx
            .finished_at
            .signed_duration_since(default_created)
            .num_days();
        if max_age
            .is_some_and(|delta| elapsed_greater_than(default_created, ctx.finished_at, delta))
        {
            failed = failed.saturating_add(1);
            facts.push_fail(
                ("postgres", &pg.id, Some(&pg.name)),
                format!("pg-cred-{}-{}", pg.id, default_cred.username),
                "Default credential overdue for rotation",
                format!(
                    "{} ({}) default user `{}` is {age_days} days old (limit {max_age_days}d).",
                    pg.name, pg.id, default_cred.username,
                ),
                "Render GET /v1/postgres/{postgresId}/credentials",
            );
        } else {
            facts.push_pass(
                format!("pg-cred-{}-{}", pg.id, default_cred.username),
                "Default credential within rotation age",
                format!(
                    "{} ({}) default user `{}` is {age_days} days old (limit {max_age_days}d).",
                    pg.name, pg.id, default_cred.username,
                ),
                "Render GET /v1/postgres/{postgresId}/credentials",
            );
        }
        // Source: https://api-docs.render.com/openapi/render-public-api-1.json
        // (PostgresCredential has no required fields; absent openConnections cannot be skipped as safe)
        for cred in read.credentials.iter().filter(|c| !c.is_default) {
            match cred.open_connections {
                Some(0) => match ctx.params.stale_credential_grace_days {
                    None => {
                        undecided = undecided.saturating_add(1);
                        missing_stale_grace = true;
                        coverage = coverage.and(true, CoverageReason::SettingNotSet);
                        facts.push_undecided(
                            format!("pg-cred-{}-{}", pg.id, cred.username),
                            "Zero-connection non-default user (grace unset)",
                            format!(
                                "{} ({}) non-default user `{}` has 0 open connections, but staleCredentialGraceDays is unset.",
                                pg.name, pg.id, cred.username
                            ),
                            "Open Compliance Render parameters",
                        );
                    }
                    Some(grace_days) => {
                        let overdue = days_delta(grace_days).is_some_and(|delta| {
                            elapsed_greater_than(default_created, ctx.finished_at, delta)
                        });
                        if overdue {
                            failed = failed.saturating_add(1);
                            facts.push_fail(
                                ("postgres", &pg.id, Some(&pg.name)),
                                format!("pg-cred-{}-{}", pg.id, cred.username),
                                "Stale non-default credential not removed",
                                format!(
                                    "{} ({}) retired user `{}` still exists with 0 open connections {age_days}d after rotation (grace {grace_days}d).",
                                    pg.name, pg.id, cred.username,
                                ),
                                "Render GET /v1/postgres/{postgresId}/credentials",
                            );
                        } else {
                            facts.push_pass(
                                format!("pg-cred-{}-{}", pg.id, cred.username),
                                "Retired credential within cleanup grace",
                                format!(
                                    "{} ({}) non-default user `{}` has 0 open connections within {grace_days}d cleanup grace.",
                                    pg.name, pg.id, cred.username
                                ),
                                "Render GET /v1/postgres/{postgresId}/credentials",
                            );
                        }
                    }
                },
                Some(_) => {}
                None => {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_undecided(
                        format!("pg-cred-{}-{}", pg.id, cred.username),
                        "Non-default credential openConnections absent",
                        format!(
                            "{} ({}) non-default user `{}` omitted openConnections; retired credential cleanup cannot be confirmed.",
                            pg.name, pg.id, cred.username
                        ),
                        "Render GET /v1/postgres/{postgresId}/credentials",
                    );
                }
            }
        }
    }
    facts.push(
        "summary",
        "Postgres credential rotation summary",
        format!(
            "Checked Render-managed credential metadata on {} active primary Postgres instances (max age {max_age_days}d): {failed} overdue/stale, {undecided} undecided.",
            primaries.len()
        ),
        "Render GET /v1/postgres/{postgresId}/credentials",
    );
    let outcome = if failed > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(primaries.len())
    };
    let blocking_settings: &[&str] = if missing_stale_grace {
        &["Stale credential grace days"]
    } else {
        &[]
    };
    ctx.finish_with_blocking_settings(
        POSTGRES_CREDENTIAL_ROTATION,
        coverage,
        outcome,
        facts,
        format!(
            "Checked Render-managed Postgres credential rotation on {} active primary databases ({failed} failed, {undecided} undecided).",
            primaries.len()
        ),
        blocking_settings,
    )
}
