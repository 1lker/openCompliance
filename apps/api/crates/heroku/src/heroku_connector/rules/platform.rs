//! Platform, network, TLS, datastore, stack, logging, and add-on governance rules (Rules 16-28).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use chrono::TimeDelta;

use super::{
    APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED, APPS_SUPPORTED_STACK, CUSTOM_DOMAINS_TLS_ACTIVE,
    DEPRECATED_SPACE_TLS_FEATURES, EvalContext, Failures, INTERNAL_APPS_USE_INTERNAL_ROUTING,
    KVS_PERSISTENCE_AND_HA_TIER, MODERN_SPACE_TLS_FEATURES, OPAQUE_IMAGE_STACKS,
    POSTGRES_HIGH_AVAILABILITY_TIER, POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE,
    PRIVATE_SPACE_DATA_ADDONS_ISOLATED, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED,
    PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN, PRODUCTION_APPS_IN_PRIVATE_SPACE,
    SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING, SOURCE, TEAM_ADDON_CONTROLS_ENFORCED, coverage_reason,
    plan_tier, valid_day_span,
};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, CoverageState, Outcome, RuleIdentity,
    },
    heroku_connector::client::{Addon, App},
};

const MODERN_SPACE_TLS_FEATURES_V1: &[&str] = &["spaces-tls-modern", "spaces-tls-salesforce"];

fn parse_cidr(source: &str) -> Option<(bool, u8)> {
    let (addr_str, prefix_str) = source.trim().split_once('/')?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    match addr_str.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(_) if prefix <= 32 => Some((false, prefix)),
        IpAddr::V6(_) if prefix <= 128 => Some((true, prefix)),
        _ => None,
    }
}

fn is_fir(generation: Option<&str>) -> bool {
    generation.is_some_and(|val| val.trim().eq_ignore_ascii_case("fir"))
}

fn is_exempt_addon(addon: &Addon, exempt: &[String]) -> bool {
    let id_lc = addon.id.trim().to_ascii_lowercase();
    let name_lc = addon.name.trim().to_ascii_lowercase();
    exempt
        .iter()
        .any(|entry| entry == &id_lc || entry == &name_lc)
}

fn addon_belongs_to_app(addon: &Addon, app: &App) -> bool {
    addon
        .app_id
        .as_deref()
        .is_some_and(|id| id.eq_ignore_ascii_case(&app.id))
        || addon
            .app_name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&app.name))
}

/// Documented Heroku Postgres plan classifications.
///
/// Sources:
/// - https://devcenter.heroku.com/articles/heroku-postgres-plans
/// - https://devcenter.heroku.com/articles/heroku-postgres-and-private-spaces
/// - https://devcenter.heroku.com/articles/heroku-postgres-plans#essential-tier
///
/// Any unrecognized or undocumented plan name (including Heroku Postgres Advanced plan levels
/// whose API slug is not documented and whose HA/isolation toggles are not exposed via Platform
/// API v3) classifies as `Unknown` and evaluates to `InsufficientEvidence` naming the plan, never
/// `Failed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PostgresPlanClass {
    Essential,
    Standard,
    Premium,
    Private,
    Shield,
    Unknown,
}

fn classify_postgres_plan(tier: &str) -> PostgresPlanClass {
    match tier {
        // https://devcenter.heroku.com/articles/heroku-postgres-plans
        // https://devcenter.heroku.com/articles/heroku-postgres-plans#essential-tier
        "essential-0" | "essential-1" | "essential-2" | "mini" | "basic" | "hobby-dev"
        | "hobby-basic" => PostgresPlanClass::Essential,
        // https://devcenter.heroku.com/articles/heroku-postgres-plans#standard-tier
        "standard-0" | "standard-2" | "standard-3" | "standard-4" | "standard-5" | "standard-6"
        | "standard-7" | "standard-8" | "standard-9" | "standard-10" => PostgresPlanClass::Standard,
        // https://devcenter.heroku.com/articles/heroku-postgres-plans#premium-tier
        "premium-0" | "premium-2" | "premium-3" | "premium-4" | "premium-5" | "premium-6"
        | "premium-7" | "premium-8" | "premium-9" | "premium-10" | "premium-l-6"
        | "premium-xl-6" | "premium-l-9" | "premium-xl-9" => PostgresPlanClass::Premium,
        // https://devcenter.heroku.com/articles/heroku-postgres-and-private-spaces
        // https://devcenter.heroku.com/articles/heroku-postgres-plans#private-tier
        "private-0" | "private-2" | "private-3" | "private-4" | "private-5" | "private-6"
        | "private-7" | "private-8" | "private-9" | "private-10" | "private-l-6"
        | "private-xl-6" | "private-l-9" | "private-xl-9" => PostgresPlanClass::Private,
        // https://devcenter.heroku.com/articles/heroku-postgres-and-private-spaces
        // https://devcenter.heroku.com/articles/heroku-postgres-plans#shield-tier
        "shield-0" | "shield-2" | "shield-3" | "shield-4" | "shield-5" | "shield-6"
        | "shield-7" | "shield-8" | "shield-9" | "shield-10" | "shield-l-6" | "shield-xl-6"
        | "shield-l-9" | "shield-xl-9" => PostgresPlanClass::Shield,
        _ => PostgresPlanClass::Unknown,
    }
}

/// Documented Heroku Key-Value Store (`heroku-redis`) plan classifications.
///
/// Source: https://devcenter.heroku.com/articles/heroku-redis#plan-tiers
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KvsPlanClass {
    Entry,
    Premium,
    Private,
    Shield,
    Unknown,
}

fn classify_kvs_plan(tier: &str) -> KvsPlanClass {
    if matches!(tier, "mini" | "hobby-dev" | "hobby") {
        KvsPlanClass::Entry
    } else if tier.starts_with("premium-") {
        KvsPlanClass::Premium
    } else if tier.starts_with("private-") {
        KvsPlanClass::Private
    } else if tier.starts_with("shield-") {
        KvsPlanClass::Shield
    } else {
        KvsPlanClass::Unknown
    }
}

/// Documented Heroku Kafka (`heroku-kafka`) plan classifications for Private Space isolation.
///
/// Source: https://devcenter.heroku.com/articles/kafka-on-heroku#plans
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KafkaPlanClass {
    CommonRuntime,
    Private,
    Shield,
    Unknown,
}

fn classify_kafka_plan(tier: &str) -> KafkaPlanClass {
    if tier.starts_with("private-") {
        KafkaPlanClass::Private
    } else if tier.starts_with("shield-") {
        KafkaPlanClass::Shield
    } else if tier.starts_with("basic-")
        || tier.starts_with("standard-")
        || tier.starts_with("extended-")
        || tier.starts_with("multi-tenant-")
    {
        KafkaPlanClass::CommonRuntime
    } else {
        KafkaPlanClass::Unknown
    }
}

/// Rule 16: `heroku-private-space-inbound-ruleset-restricted`
pub(crate) fn eval_private_space_inbound_ruleset(ctx: &EvalContext<'_>) -> CheckResult {
    eval_private_space_inbound_ruleset_for(ctx, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED)
}

pub(crate) fn eval_private_space_inbound_ruleset_for(
    ctx: &EvalContext<'_>,
    rule: RuleIdentity,
) -> CheckResult {
    let is_v1 = rule.version.ends_with("@1");
    let inputs = ctx.inputs;
    let scope = vec!["spaces".to_owned(), "inbound-ruleset".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.spaces_error {
        coverage = coverage.and(!inputs.spaces.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-spaces",
            "GET /spaces",
            "Team viewer/admin role with OAuth scope read",
            err,
        ));
    }

    if inputs.spaces.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-private-spaces",
                "No Private Spaces provisioned",
                "The workspace has no Heroku Private Spaces or Shield Private Spaces (plan-gated feature).",
                SOURCE,
            ));
        }
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Private Spaces available to inspect inbound rulesets.",
        );
    }

    let public_spaces = ctx.params.public_facing_spaces.as_deref().unwrap_or(&[]);
    let min_v4_prefix = ctx.params.min_ipv4_prefix_length;
    if let Some(min_bits) = min_v4_prefix
        && min_bits > 32
    {
        facts.push(ctx.obs(
            "invalid-parameter-min-ipv4-prefix-length",
            "Invalid minIpv4PrefixLength parameter",
            format!("minIpv4PrefixLength ({min_bits}) exceeds the maximum IPv4 CIDR prefix length of 32."),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "minIpv4PrefixLength is out of range (must be <= 32).",
        );
    }

    let mut checked = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut exempted = 0u32;

    for space in &inputs.spaces {
        if space
            .state
            .as_deref()
            .is_some_and(|st| st.eq_ignore_ascii_case("allocating"))
        {
            continue;
        }
        if EvalContext::matches_app(&space.id, &space.name, public_spaces) {
            exempted = exempted.saturating_add(1);
            continue;
        }
        if let Some(err) = inputs.space_inbound_rulesets_errors.get(&space.id).copied() {
            coverage = coverage.and(checked > 0 || failed > 0, coverage_reason(err));
            let perm_hint = if is_v1 {
                "Team admin or Private Space read permission with OAuth scope read"
            } else {
                "Team admin role with OAuth scope read"
            };
            facts.push(ctx.error_obs(
                format!("gap-ruleset-{}", space.id),
                &format!("GET /spaces/{}/inbound-ruleset", space.name),
                perm_hint,
                err,
            ));
            continue;
        }
        let Some(ruleset) = inputs.space_inbound_rulesets.get(&space.id) else {
            coverage = coverage.and(checked > 0 || failed > 0, CoverageReason::SourceUnavailable);
            continue;
        };
        checked = checked.saturating_add(1);
        if ruleset.rules.is_empty() {
            if is_v1 {
                undecided = undecided.saturating_add(1);
                facts.push(ctx.obs(
                    format!("empty-ruleset-{}", space.id),
                    "Empty inbound ruleset",
                    format!(
                        "Private Space {} has an empty inbound ruleset; confirm explicit CIDR allowlisting.",
                        space.name
                    ),
                    format!("{SOURCE}, space {} inbound-ruleset", space.name),
                ));
            } else {
                facts.push(ctx.obs(
                    format!("ok-empty-ruleset-{}", space.id),
                    "Deny-all Private Space inbound ruleset",
                    format!(
                        "Private Space {} has an empty inbound ruleset (rules: []), which denies all inbound traffic — compliant.",
                        space.name
                    ),
                    format!("{SOURCE}, space {} inbound-ruleset", space.name),
                ));
            }
            continue;
        }
        let mut space_violations = Vec::new();
        for rule in &ruleset.rules {
            if !rule.action.trim().eq_ignore_ascii_case("allow") {
                continue;
            }
            let src = rule.source.trim();
            match parse_cidr(src) {
                Some((_, 0)) => {
                    space_violations.push(format!("unrestricted internet allow rule {src}"));
                }
                Some((false, prefix))
                    if min_v4_prefix.is_some_and(|min_bits| prefix < min_bits) =>
                {
                    space_violations.push(format!(
                        "IPv4 CIDR {src} is broader than minimum /{0}",
                        min_v4_prefix.unwrap_or_default()
                    ));
                }
                Some(_) => {}
                None if src == "0.0.0.0/0" || src == "::/0" => {
                    space_violations.push(format!("unrestricted internet allow rule {src}"));
                }
                None => failures.incomplete = true,
            }
        }
        if !space_violations.is_empty() {
            failures.add("space", &space.id, &space.name);
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-ruleset-{}", space.id),
                "Unrestricted Private Space inbound ruleset",
                format!(
                    "Private Space {} inbound ruleset failed: {}.",
                    space.name,
                    space_violations.join("; ")
                ),
                format!("{SOURCE}, space {} inbound-ruleset", space.name),
            ));
        } else {
            facts.push(ctx.obs(
                format!("ok-ruleset-{}", space.id),
                "Restricted Private Space inbound ruleset",
                format!(
                    "Private Space {} enforces {} explicit Trusted IP Range rule(s) with no unrestricted internet ingress.",
                    space.name,
                    ruleset.rules.len()
                ),
                format!("{SOURCE}, space {} inbound-ruleset", space.name),
            ));
        }
    }

    let summary_detail = if is_v1 {
        format!(
            "Checked {checked} non-public Private Space(s) ({exempted} public-facing exempted): {failed} failed, {undecided} undecided."
        )
    } else {
        format!(
            "Checked {checked} non-public Private Space(s) ({exempted} public-facing exempted): {failed} failed."
        )
    };
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Private Space inbound rulesets summary",
            summary_detail,
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || (is_v1 && undecided > 0) {
        Outcome::InsufficientEvidence
    } else if checked == 0 && exempted > 0 {
        Outcome::NotApplicable
    } else if checked == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        rule,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated inbound rulesets on {checked} Private Space(s) ({failed} failed)."),
    );
    failures.attach(result)
}

/// Rule 17: `heroku-production-apps-in-private-space`
pub(crate) fn eval_production_apps_in_private_space(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "spaces".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.spaces_error {
        coverage = coverage.and(!inputs.spaces.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-spaces",
            "GET /spaces",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    if inputs.spaces.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-private-spaces",
                "Private Spaces not provisioned",
                "No Private Spaces exist on this workspace; production Private Space isolation is plan-gated.",
                SOURCE,
            ));
        }
        return ctx.finish(
            PRODUCTION_APPS_IN_PRIVATE_SPACE,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Private Spaces provisioned on this Heroku workspace.",
        );
    }

    let require_shield = ctx.params.require_shield_space == Some(true);
    let has_shield_space = inputs.spaces.iter().any(|space| space.shield == Some(true));
    let any_unknown_shield = inputs.spaces.iter().any(|space| space.shield.is_none());
    if require_shield && !has_shield_space {
        if any_unknown_shield {
            facts.push(ctx.obs(
                "unknown-space-shield",
                "Private Space shield status missing",
                "requireShieldSpace is true, and Heroku omitted the shield flag on one or more Private Spaces.",
                SOURCE,
            ));
            return ctx.finish(
                PRODUCTION_APPS_IN_PRIVATE_SPACE,
                scope,
                coverage.and(true, CoverageReason::SourceUnavailable),
                Outcome::InsufficientEvidence,
                facts,
                "Could not confirm whether Shield Private Spaces are provisioned.",
            );
        }
        facts.push(ctx.obs(
            "plan-no-shield-spaces",
            "Shield Private Spaces not provisioned",
            "requireShieldSpace is true, but no Shield Private Space exists on this workspace (Shield Private Spaces require a Shield SKU and Cedar generation).",
            SOURCE,
        ));
        return ctx.finish(
            PRODUCTION_APPS_IN_PRIVATE_SPACE,
            scope,
            Coverage::interrupted(false, CoverageReason::OutOfLicence),
            Outcome::InsufficientEvidence,
            facts,
            "No Shield Private Space is provisioned on this workspace.",
        );
    }

    let prod_filter = ctx
        .params
        .production_apps
        .as_deref()
        .filter(|list| !list.is_empty());
    let apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| match prod_filter {
            Some(prod) => EvalContext::matches_app(&app.id, &app.name, prod),
            None => app.team_id.is_some() || app.team_name.is_some(),
        })
        .collect();

    if apps.is_empty() {
        facts.push(ctx.obs(
            "no-in-scope-apps",
            "No in-scope production apps",
            "No active apps matched productionApps (or team apps).",
            SOURCE,
        ));
        return ctx.finish(
            PRODUCTION_APPS_IN_PRIVATE_SPACE,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No active in-scope production apps found.",
        );
    }

    let mut failed = 0u32;
    let mut fir_shield_gap = 0u32;
    let mut shield_undecided = 0u32;
    let mut compliant = 0u32;

    for app in &apps {
        let Some(space) = &app.space else {
            failures.add("app", &app.id, &app.name);
            failed = failed.saturating_add(1);
            facts.push(ctx.obs(
                format!("fail-common-runtime-{}", app.id),
                "Production app in Common Runtime",
                format!(
                    "Active production app {} has space: null (runs in shared Common Runtime rather than a Private Space).",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
            continue;
        };
        if require_shield {
            if is_fir(app.generation.as_deref()) {
                fir_shield_gap = fir_shield_gap.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fir-no-shield-{}", app.id),
                    "Shield unavailable on Fir generation",
                    format!(
                        "App {} runs in Fir Private Space {}; Shield Private Spaces are Cedar-only.",
                        app.name, space.name
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            } else {
                match space.shield {
                    Some(true) => compliant = compliant.saturating_add(1),
                    Some(false) => {
                        failures.add("app", &app.id, &app.name);
                        failed = failed.saturating_add(1);
                        facts.push(ctx.obs(
                            format!("fail-non-shield-{}", app.id),
                            "Production app outside Shield Private Space",
                            format!(
                                "Active production app {} runs in standard Private Space {} (shield: false) while requireShieldSpace is true.",
                                app.name, space.name
                            ),
                            format!("{SOURCE}, app {}", app.name),
                        ));
                    }
                    None => {
                        shield_undecided = shield_undecided.saturating_add(1);
                        coverage = coverage.and(
                            compliant > 0 || failed > 0,
                            CoverageReason::SourceUnavailable,
                        );
                        facts.push(ctx.obs(
                            format!("undecided-shield-{}", app.id),
                            "Private Space shield status missing",
                            format!(
                                "Active production app {} runs in Private Space {}, which did not report shield status.",
                                app.name, space.name
                            ),
                            format!("{SOURCE}, app {}", app.name),
                        ));
                    }
                }
            }
        } else {
            compliant = compliant.saturating_add(1);
        }
    }

    if fir_shield_gap > 0 {
        coverage = coverage.and(compliant > 0 || failed > 0, CoverageReason::OutOfLicence);
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Production Private Space isolation summary",
            format!(
                "Checked {} active production app(s): {compliant} isolated, {failed} failed, {fir_shield_gap} on Fir (Shield unavailable), {shield_undecided} unknown shield state.",
                apps.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete
        || fir_shield_gap > 0
        || shield_undecided > 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= shield_undecided > 0 || fir_shield_gap > 0;
    let result = ctx.finish(
        PRODUCTION_APPS_IN_PRIVATE_SPACE,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated Private Space isolation across {} production app(s) ({failed} failed).",
            apps.len()
        ),
    );
    failures.attach(result)
}

/// Rule 18: `heroku-internal-apps-use-internal-routing`
pub(crate) fn eval_internal_apps_internal_routing(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "spaces".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }
    if let Some(err) = inputs.spaces_error {
        coverage = coverage.and(!inputs.spaces.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-spaces",
            "GET /spaces",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }

    let Some(internal_list) = ctx
        .params
        .internal_apps
        .as_deref()
        .filter(|list| !list.is_empty())
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Internal apps not configured",
            "Configure internalApps to designate internal-only Heroku services that must use Internal Routing.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            INTERNAL_APPS_USE_INTERNAL_ROUTING,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "internalApps is not configured.",
            &["Internal apps"],
        );
    };

    let has_cedar_space = inputs
        .spaces
        .iter()
        .any(|space| !is_fir(space.generation.as_deref()));
    if !has_cedar_space {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-cedar-space",
                "Cedar Private Spaces required",
                "Internal Routing is available only in Cedar-generation Private Spaces or Shield Private Spaces (unavailable on Common Runtime and Fir).",
                SOURCE,
            ));
        }
        return ctx.finish(
            INTERNAL_APPS_USE_INTERNAL_ROUTING,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Cedar Private Spaces exist to evaluate Internal Routing.",
        );
    }

    let active_apps = ctx.active_apps();
    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for target_app in internal_list {
        let matched = active_apps.iter().find(|app| {
            EvalContext::matches_app(&app.id, &app.name, std::slice::from_ref(target_app))
        });
        let Some(app) = matched else {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("missing-internal-app-{target_app}"),
                "Designated internal app not found",
                format!("Designated internal app '{target_app}' was not returned by GET /apps."),
                SOURCE,
            ));
            continue;
        };
        if is_fir(app.generation.as_deref()) {
            undecided = undecided.saturating_add(1);
            coverage = coverage.and(compliant > 0 || failed > 0, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                format!("fir-internal-app-{}", app.id),
                "Internal Routing unavailable on Fir",
                format!(
                    "App {} runs on Fir generation where Internal Routing is not yet available.",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
            continue;
        }
        match (&app.space, app.internal_routing) {
            (Some(space), Some(true)) => {
                compliant = compliant.saturating_add(1);
                facts.push(ctx.obs(
                    format!("ok-internal-app-{}", app.id),
                    "Internal Routing enabled",
                    format!(
                        "App {} runs in Private Space {} with internal_routing: true.",
                        app.name, space.name
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            }
            (Some(space), None) => {
                // `internal_routing` is nullable (`['boolean', 'null']`) in
                // https://api.heroku.com/schema; fail closed to InsufficientEvidence.
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(
                    compliant > 0 || failed > 0,
                    CoverageReason::SourceUnavailable,
                );
                facts.push(ctx.obs(
                    format!("undecided-internal-app-{}", app.id),
                    "Internal Routing state missing",
                    format!(
                        "Designated internal app {} runs in Private Space {} but Heroku omitted internal_routing.",
                        app.name, space.name
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            }
            _ => {
                failures.add("app", &app.id, &app.name);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-internal-app-{}", app.id),
                    "Designated internal app publicly routable",
                    format!(
                        "Designated internal app {} has space={} and internal_routing={:?}.",
                        app.name,
                        app.space
                            .as_ref()
                            .map_or("null (Common Runtime)", |space| space.name.as_str()),
                        app.internal_routing
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            }
        }
    }

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || compliant == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        INTERNAL_APPS_USE_INTERNAL_ROUTING,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated Internal Routing across {} designated app(s) ({failed} exposed).",
            internal_list.len()
        ),
    );
    failures.attach(result)
}

/// Rule 19: `heroku-private-space-data-addons-isolated`
pub(crate) fn eval_private_space_data_addons_isolated(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["spaces".to_owned(), "apps".to_owned(), "addons".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.spaces_error {
        coverage = coverage.and(!inputs.spaces.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs(
            "gap-spaces",
            "GET /spaces",
            "Team viewer role with OAuth scope read",
            err,
        ));
    }
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    if inputs.spaces.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-private-spaces",
                "No Private Spaces provisioned",
                "Private Space data add-on isolation applies only when Private Spaces or Shield Private Spaces are provisioned.",
                SOURCE,
            ));
        }
        return ctx.finish(
            PRIVATE_SPACE_DATA_ADDONS_ISOLATED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Private Spaces exist on this workspace.",
        );
    }

    let space_apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| app.space.is_some())
        .collect();
    let all_addons = ctx.all_addons();
    let exempt = ctx.params.exempt_addons.as_deref().unwrap_or(&[]);
    let require_shield_plans = ctx.params.require_shield_data_plans == Some(true);

    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for app in &space_apps {
        if let Some(err) = inputs.app_addons_errors.get(&app.id).copied() {
            coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-addons-{}", app.id),
                &format!("GET /apps/{}/addons", app.name),
                "Team admin or App Deploy/Operate permission with OAuth scope read",
                err,
            ));
        } else if !inputs.app_addons.contains_key(&app.id) {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            facts.push(ctx.obs(
                format!("missing-addons-{}", app.id),
                "App add-ons unread",
                format!(
                    "Add-ons were not returned for Private Space app {}.",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
        }
        let shield_state = app.space.as_ref().and_then(|s| s.shield);
        for addon in all_addons
            .iter()
            .filter(|addon| addon_belongs_to_app(addon, app))
        {
            let service = addon.addon_service_name.trim().to_ascii_lowercase();
            if !matches!(
                service.as_str(),
                "heroku-postgresql" | "heroku-redis" | "heroku-kafka"
            ) {
                continue;
            }
            if is_exempt_addon(addon, exempt) {
                continue;
            }
            let tier = plan_tier(&addon.plan_name);
            enum Isolation {
                Shield,
                Private,
                Public,
                Unknown,
            }
            let isolation = match service.as_str() {
                "heroku-postgresql" => match classify_postgres_plan(&tier) {
                    PostgresPlanClass::Shield => Isolation::Shield,
                    PostgresPlanClass::Private => Isolation::Private,
                    PostgresPlanClass::Essential
                    | PostgresPlanClass::Standard
                    | PostgresPlanClass::Premium => Isolation::Public,
                    PostgresPlanClass::Unknown => Isolation::Unknown,
                },
                "heroku-redis" => match classify_kvs_plan(&tier) {
                    KvsPlanClass::Shield => Isolation::Shield,
                    KvsPlanClass::Private => Isolation::Private,
                    KvsPlanClass::Entry | KvsPlanClass::Premium => Isolation::Public,
                    KvsPlanClass::Unknown => Isolation::Unknown,
                },
                "heroku-kafka" => match classify_kafka_plan(&tier) {
                    KafkaPlanClass::Shield => Isolation::Shield,
                    KafkaPlanClass::Private => Isolation::Private,
                    KafkaPlanClass::CommonRuntime => Isolation::Public,
                    KafkaPlanClass::Unknown => Isolation::Unknown,
                },
                _ => unreachable!(),
            };

            match isolation {
                Isolation::Unknown => {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("unknown-addon-plan-{}", addon.id),
                        "Unrecognized data add-on plan tier",
                        format!(
                            "Add-on {} ({}) on app {} uses plan '{}', whose Private/Shield network isolation cannot be determined from documented Heroku plan tiers.",
                            addon.name, addon.addon_service_name, app.name, addon.plan_name
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
                Isolation::Shield => {
                    compliant = compliant.saturating_add(1);
                }
                Isolation::Private => match (require_shield_plans, shield_state) {
                    (true, Some(true)) => {
                        failures.add("addon", &addon.id, &addon.name);
                        failed = failed.saturating_add(1);
                        facts.push(ctx.obs(
                            format!("fail-public-addon-{}", addon.id),
                            "Non-Shield data add-on in Shield Private Space",
                            format!(
                                "Data add-on {} ({}) attached to Shield space app {} runs on non-Shield plan '{}' while requireShieldDataPlans is true.",
                                addon.name, addon.addon_service_name, app.name, addon.plan_name
                            ),
                            format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                        ));
                    }
                    (true, None) => {
                        undecided = undecided.saturating_add(1);
                        coverage = coverage.and(
                            compliant > 0 || failed > 0,
                            CoverageReason::SourceUnavailable,
                        );
                        facts.push(ctx.obs(
                            format!("undecided-shield-addon-{}", addon.id),
                            "Private Space shield status missing for data add-on",
                            format!(
                                "Data add-on {} ({}) runs on Private plan '{}' attached to app {}, whose Private Space omitted shield status while requireShieldDataPlans is true.",
                                addon.name, addon.addon_service_name, addon.plan_name, app.name
                            ),
                            format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                        ));
                    }
                    _ => {
                        compliant = compliant.saturating_add(1);
                    }
                },
                Isolation::Public => {
                    failures.add("addon", &addon.id, &addon.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-public-addon-{}", addon.id),
                        "Non-isolated data add-on in Private Space",
                        format!(
                            "Data add-on {} ({}) attached to {} space app {} runs on non-isolated plan '{}'.",
                            addon.name,
                            addon.addon_service_name,
                            if shield_state == Some(true) {
                                "Shield"
                            } else {
                                "Private"
                            },
                            app.name,
                            addon.plan_name
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
            }
        }
    }

    for (team_id, err) in &inputs.team_addons_errors {
        coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(*err));
        facts.push(ctx.error_obs(
            format!("gap-team-addons-{team_id}"),
            &format!("GET /teams/{team_id}/addons"),
            "Team admin role with OAuth scope read",
            *err,
        ));
    }

    let total = compliant.saturating_add(failed).saturating_add(undecided);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Private Space data add-on isolation summary",
            format!(
                "Inspected {total} non-exempt data add-on(s) on {} Private Space app(s): {compliant} isolated, {failed} non-isolated, {undecided} undecided.",
                space_apps.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 {
        Outcome::InsufficientEvidence
    } else if total == 0 {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        PRIVATE_SPACE_DATA_ADDONS_ISOLATED,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {total} Private Space data add-on(s) ({failed} non-isolated)."),
    );
    failures.attach(result)
}

/// Rule 20: `heroku-custom-domains-tls-active`
pub(crate) fn eval_custom_domains_tls_active(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "apps".to_owned(),
        "domains".to_owned(),
        "sni-endpoints".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    let active_apps = ctx.active_apps();
    let external_tls = ctx.params.external_tls_domains.as_deref().unwrap_or(&[]);
    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for app in &active_apps {
        if let Some(err) = inputs.app_domains_errors.get(&app.id).copied() {
            coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-domains-{}", app.id),
                &format!("GET /apps/{}/domains", app.name),
                "Team viewer role or App View permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(domains) = inputs.app_domains.get(&app.id) else {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        for domain in domains
            .iter()
            .filter(|dom| dom.kind.trim().eq_ignore_ascii_case("custom"))
        {
            let host = domain.hostname.trim().to_ascii_lowercase();
            if external_tls.iter().any(|entry| entry == &host) {
                continue;
            }
            let acm_status_issued = domain
                .acm_status
                .as_deref()
                .is_some_and(|st| st.trim().eq_ignore_ascii_case("cert issued"));
            if app.acm == Some(true) && acm_status_issued {
                compliant = compliant.saturating_add(1);
                continue;
            }
            if let Some(sni_id) = &domain.sni_endpoint_id {
                if let Some(err) = inputs.app_sni_endpoints_errors.get(&app.id).copied() {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(true, coverage_reason(err));
                    facts.push(ctx.error_obs(
                        format!("gap-sni-{}", app.id),
                        &format!("GET /apps/{}/sni-endpoints", app.name),
                        "Team admin or App Manage permission with OAuth scope read",
                        err,
                    ));
                    continue;
                }
                let Some(sni_list) = inputs.app_sni_endpoints.get(&app.id) else {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(
                        compliant > 0 || failed > 0,
                        CoverageReason::SourceUnavailable,
                    );
                    facts.push(ctx.obs(
                        format!("missing-sni-{}", app.id),
                        "SNI endpoints unread",
                        format!(
                            "SNI endpoints were not returned for active app {} (custom domain {} references SNI endpoint {sni_id}).",
                            app.name, domain.hostname
                        ),
                        format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                    ));
                    continue;
                };
                let Some(sni) = sni_list.iter().find(|sni| &sni.id == sni_id) else {
                    failures.add("domain", &domain.id, &domain.hostname);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-domain-sni-{}-{}", app.id, domain.id),
                        "Custom domain SNI endpoint missing",
                        format!(
                            "Custom domain {} on app {} references SNI endpoint {sni_id}, which was not found.",
                            domain.hostname, app.name
                        ),
                        format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                    ));
                    continue;
                };
                let Some(cert) = &sni.ssl_cert else {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(
                        compliant > 0 || failed > 0,
                        CoverageReason::SourceUnavailable,
                    );
                    facts.push(ctx.obs(
                        format!("undecided-domain-sni-{}-{}", app.id, domain.id),
                        "Custom domain SNI certificate metadata absent",
                        format!(
                            "Custom domain {} on app {} references SNI endpoint {sni_id}, which omitted ssl_cert metadata.",
                            domain.hostname, app.name
                        ),
                        format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                    ));
                    continue;
                };
                let explicit_invalid = cert.self_signed == Some(true)
                    || cert.ca_signed == Some(false)
                    || cert.starts_at.is_some_and(|start| start > ctx.finished_at)
                    || cert.expires_at.is_some_and(|exp| exp <= ctx.finished_at);
                if explicit_invalid {
                    failures.incomplete |= cert.ca_signed.is_none()
                        || cert.self_signed.is_none()
                        || cert.starts_at.is_none()
                        || cert.expires_at.is_none();
                    failures.add("domain", &domain.id, &domain.hostname);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-domain-sni-{}-{}", app.id, domain.id),
                        "Custom domain SNI certificate invalid or expired",
                        format!(
                            "Custom domain {} on app {} references SNI endpoint {sni_id}, whose certificate is untrusted, expired, or not yet valid.",
                            domain.hostname, app.name
                        ),
                        format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                    ));
                } else if cert.self_signed == Some(false)
                    && cert.ca_signed == Some(true)
                    && cert.starts_at.is_some()
                    && cert.expires_at.is_some()
                {
                    compliant = compliant.saturating_add(1);
                } else {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(
                        compliant > 0 || failed > 0,
                        CoverageReason::SourceUnavailable,
                    );
                    facts.push(ctx.obs(
                        format!("undecided-domain-sni-cert-{}-{}", app.id, domain.id),
                        "Custom domain SNI certificate metadata incomplete",
                        format!(
                            "Custom domain {} on app {} references SNI endpoint {sni_id}, whose ssl_cert omitted trust or validity fields (ca_signed={:?}, self_signed={:?}, starts_at={}, expires_at={}).",
                            domain.hostname,
                            app.name,
                            cert.ca_signed,
                            cert.self_signed,
                            cert.starts_at.is_some(),
                            cert.expires_at.is_some()
                        ),
                        format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                    ));
                }
            } else if app.acm.is_none() && acm_status_issued {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(
                    compliant > 0 || failed > 0,
                    CoverageReason::SourceUnavailable,
                );
                facts.push(ctx.obs(
                    format!("undecided-domain-acm-{}-{}", app.id, domain.id),
                    "App ACM state missing",
                    format!(
                        "Custom domain {} on app {} reports acm_status 'cert issued', but app.acm was omitted.",
                        domain.hostname, app.name
                    ),
                    format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                ));
            } else {
                failures.add("domain", &domain.id, &domain.hostname);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-domain-tls-{}-{}", app.id, domain.id),
                    "Custom domain lacks active TLS",
                    format!(
                        "Custom domain {} on app {} has app.acm={:?}, acm_status={:?}, and no SNI endpoint.",
                        domain.hostname, app.name, app.acm, domain.acm_status
                    ),
                    format!("{SOURCE}, app {} domain {}", app.name, domain.hostname),
                ));
            }
        }
    }

    let total = compliant.saturating_add(failed).saturating_add(undecided);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Custom domain TLS summary",
            format!(
                "Inspected {total} non-exempt custom domain(s): {compliant} with active TLS, {failed} without active TLS, {undecided} undecided."
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 {
        Outcome::InsufficientEvidence
    } else if total == 0 {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        CUSTOM_DOMAINS_TLS_ACTIVE,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated custom domain TLS across {total} domain(s) ({failed} missing TLS)."),
    );
    failures.attach(result)
}

/// Rule 21: `heroku-sni-certificates-valid-and-not-expiring`
pub(crate) fn eval_sni_certificates_valid(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "sni-endpoints".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    let min_days = ctx.params.min_cert_days_remaining;
    let min_expiry_cutoff = if let Some(days) = min_days {
        let cutoff = if valid_day_span(ctx.finished_at, days) {
            TimeDelta::try_days(i64::from(days))
                .and_then(|delta| ctx.finished_at.checked_add_signed(delta))
        } else {
            None
        };
        let Some(cutoff) = cutoff else {
            facts.push(ctx.obs(
                "invalid-parameter-min-cert-days-remaining",
                "Invalid minCertDaysRemaining parameter",
                format!(
                    "minCertDaysRemaining ({days}) exceeds representable calendar date bounds for this run."
                ),
                "Open Compliance Heroku parameters",
            ));
            return ctx.finish(
                SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING,
                scope,
                coverage,
                Outcome::InsufficientEvidence,
                facts,
                "minCertDaysRemaining is out of range.",
            );
        };
        Some((days, cutoff))
    } else {
        None
    };

    let active_apps = ctx.active_apps();
    let mut valid = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for app in &active_apps {
        if let Some(err) = inputs.app_sni_endpoints_errors.get(&app.id).copied() {
            coverage = coverage.and(valid > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-sni-{}", app.id),
                &format!("GET /apps/{}/sni-endpoints", app.name),
                "Team admin or App Manage permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(endpoints) = inputs.app_sni_endpoints.get(&app.id) else {
            coverage = coverage.and(valid > 0 || failed > 0, CoverageReason::SourceUnavailable);
            facts.push(ctx.obs(
                format!("missing-sni-{}", app.id),
                "SNI endpoints unread",
                format!(
                    "SNI endpoints were not returned for active app {}.",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
            continue;
        };
        for sni in endpoints {
            let Some(cert) = &sni.ssl_cert else {
                undecided = undecided.saturating_add(1);
                facts.push(ctx.obs(
                    format!("sni-no-cert-{}", sni.id),
                    "SNI certificate metadata absent",
                    format!(
                        "SNI endpoint {} on app {} returned no ssl_cert metadata.",
                        sni.name, app.name
                    ),
                    format!("{SOURCE}, app {} sni {}", app.name, sni.name),
                ));
                continue;
            };
            let mut reasons = Vec::new();
            if cert.self_signed == Some(true) {
                reasons.push("self_signed? is true".to_owned());
            }
            if cert.ca_signed == Some(false) {
                reasons.push("ca_signed? is false".to_owned());
            }
            if cert.starts_at.is_some_and(|start| start > ctx.finished_at) {
                reasons.push("certificate is not yet valid".to_owned());
            }
            if let Some(expires_at) = cert.expires_at {
                if expires_at <= ctx.finished_at {
                    reasons.push(format!("expired on {}", expires_at.format("%-d %b %Y")));
                } else if let Some((days, cutoff)) = min_expiry_cutoff
                    && expires_at <= cutoff
                {
                    let remaining = (expires_at - ctx.finished_at).num_days().max(0);
                    reasons.push(format!(
                        "expires in {remaining} day(s) (minimum required: {days} day(s))"
                    ));
                }
            }

            failures.incomplete |= cert.ca_signed.is_none()
                || cert.self_signed.is_none()
                || cert.starts_at.is_none()
                || cert.expires_at.is_none();
            if !reasons.is_empty() {
                failures.add("sni-endpoint", &sni.id, &sni.name);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-sni-cert-{}", sni.id),
                    "Invalid or expiring SNI certificate",
                    format!(
                        "SNI endpoint {} on app {} failed: {}.",
                        sni.name,
                        app.name,
                        reasons.join("; ")
                    ),
                    format!("{SOURCE}, app {} sni {}", app.name, sni.name),
                ));
            } else if cert.ca_signed != Some(true)
                || cert.self_signed != Some(false)
                || cert.starts_at.is_none()
                || cert.expires_at.is_none()
                || min_days.is_none()
            {
                undecided = undecided.saturating_add(1);
            } else {
                valid = valid.saturating_add(1);
            }
        }
    }

    let total = valid.saturating_add(failed).saturating_add(undecided);
    let mut blocking_settings: Vec<&str> = Vec::new();
    if min_days.is_none() && total > 0 && failed == 0 {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        blocking_settings.push("Minimum SNI certificate days remaining");
        facts.push(ctx.obs(
            "missing-parameter",
            "Expiry threshold not configured",
            "Configure minCertDaysRemaining to verify SNI certificates are not nearing expiry.",
            "Open Compliance Heroku parameters",
        ));
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "SNI TLS certificates summary",
            format!(
                "Inspected {total} SNI endpoint certificate(s): {valid} valid, {failed} invalid/expiring, {undecided} undecided."
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 {
        Outcome::InsufficientEvidence
    } else if total == 0 {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0 || min_days.is_none();
    let result = ctx.finish_with_blocking_settings(
        SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated {total} SNI certificate(s) ({failed} invalid/expiring)."),
        &blocking_settings,
    );
    failures.attach(result)
}

/// Rule 22: `heroku-private-space-tls-cipher-suite-modern`
pub(crate) fn eval_private_space_tls_cipher_suite(ctx: &EvalContext<'_>) -> CheckResult {
    eval_private_space_tls_cipher_suite_for(ctx, PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN)
}

pub(crate) fn eval_private_space_tls_cipher_suite_for(
    ctx: &EvalContext<'_>,
    rule: RuleIdentity,
) -> CheckResult {
    let is_v1 = rule.version.ends_with("@1");
    let modern_features = if is_v1 {
        MODERN_SPACE_TLS_FEATURES_V1
    } else {
        MODERN_SPACE_TLS_FEATURES
    };
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "app-features".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    let cedar_space_apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| app.space.is_some() && !is_fir(app.generation.as_deref()))
        .collect();

    if cedar_space_apps.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-cedar-space-apps",
                "No Cedar Private Space apps",
                "TLS cipher feature toggles apply only to Cedar-generation Private Space apps; Common Runtime and Fir TLS 1.2/1.3 cipher suites are platform-managed.",
                SOURCE,
            ));
        }
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Cedar Private Space apps exist to evaluate TLS cipher features.",
        );
    }

    let mut compliant = 0u32;
    let mut failed = 0u32;

    for app in &cedar_space_apps {
        if let Some(err) = inputs.app_features_errors.get(&app.id).copied() {
            coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-features-{}", app.id),
                &format!("GET /apps/{}/features", app.name),
                "Team viewer role or App View permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(features) = inputs.app_features.get(&app.id) else {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        let has_modern = features.iter().any(|feat| {
            feat.enabled
                && modern_features
                    .iter()
                    .any(|name| feat.name.eq_ignore_ascii_case(name))
        });
        let has_salesforce_tls = features
            .iter()
            .any(|feat| feat.enabled && feat.name.eq_ignore_ascii_case("spaces-tls-salesforce"));
        let deprecated_enabled: Vec<&str> = features
            .iter()
            .filter(|feat| {
                feat.enabled
                    && DEPRECATED_SPACE_TLS_FEATURES
                        .iter()
                        .any(|name| feat.name.eq_ignore_ascii_case(name))
            })
            .map(|feat| feat.name.as_str())
            .collect();

        if !deprecated_enabled.is_empty() || !has_modern {
            failures.add("app", &app.id, &app.name);
            failed = failed.saturating_add(1);
            let reason = if !deprecated_enabled.is_empty() {
                format!(
                    "deprecated TLS cipher feature(s) enabled: {}",
                    deprecated_enabled.join(", ")
                )
            } else if is_v1 {
                "neither spaces-tls-modern nor spaces-tls-salesforce is enabled (reverts to legacy CBC-SHA defaults)".to_owned()
            } else if has_salesforce_tls {
                "spaces-tls-salesforce is enabled without spaces-tls-modern (spaces-tls-salesforce retains static-RSA and CBC-SHA1 cipher suites and does not meet modern TLS requirements)".to_owned()
            } else {
                "spaces-tls-modern is not enabled (reverts to legacy CBC-SHA defaults)".to_owned()
            };
            facts.push(ctx.obs(
                format!("fail-tls-ciphers-{}", app.id),
                "Non-modern Cedar Private Space TLS ciphers",
                format!("App {} failed: {reason}.", app.name),
                format!("{SOURCE}, app {} features", app.name),
            ));
        } else {
            compliant = compliant.saturating_add(1);
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Cedar Private Space TLS cipher summary",
            format!(
                "Checked {} Cedar Private Space app(s): {compliant} modern, {failed} non-modern.",
                cedar_space_apps.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || compliant == 0 {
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
        format!(
            "Evaluated TLS cipher features on {} Cedar Private Space app(s) ({failed} failed).",
            cedar_space_apps.len()
        ),
    );
    failures.attach(result)
}

/// Rule 23: `heroku-postgres-production-tier-rollback-capable`
pub(crate) fn eval_postgres_rollback_capable(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "addons".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    let Some(prod_list) = ctx
        .params
        .production_apps
        .as_deref()
        .filter(|list| !list.is_empty())
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Production apps not configured",
            "Configure productionApps to identify which Heroku Postgres add-ons require Continuous Protection Rollback.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "productionApps is not configured.",
            &["Production apps"],
        );
    };

    let prod_apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| EvalContext::matches_app(&app.id, &app.name, prod_list))
        .collect();
    let all_addons = ctx.all_addons();
    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for app in &prod_apps {
        if let Some(err) = inputs.app_addons_errors.get(&app.id).copied() {
            coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-addons-{}", app.id),
                &format!("GET /apps/{}/addons", app.name),
                "Team admin or App Deploy/Operate permission with OAuth scope read",
                err,
            ));
        } else if !inputs.app_addons.contains_key(&app.id) {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            facts.push(ctx.obs(
                format!("missing-addons-{}", app.id),
                "App add-ons unread",
                format!("Add-ons were not returned for production app {}.", app.name),
                format!("{SOURCE}, app {}", app.name),
            ));
        }
        for addon in all_addons.iter().filter(|addon| {
            addon
                .addon_service_name
                .trim()
                .eq_ignore_ascii_case("heroku-postgresql")
                && addon_belongs_to_app(addon, app)
        }) {
            let tier = plan_tier(&addon.plan_name);
            match classify_postgres_plan(&tier) {
                PostgresPlanClass::Essential => {
                    failures.add("addon", &addon.id, &addon.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-pg-rollback-{}", addon.id),
                        "Production Postgres lacks Rollback capability",
                        format!(
                            "Heroku Postgres add-on {} on production app {} runs on plan '{}' (Essential/entry plans do not include Continuous Protection Rollback).",
                            addon.name, app.name, addon.plan_name
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
                PostgresPlanClass::Standard
                | PostgresPlanClass::Premium
                | PostgresPlanClass::Private
                | PostgresPlanClass::Shield => {
                    compliant = compliant.saturating_add(1);
                }
                PostgresPlanClass::Unknown => {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("unknown-pg-plan-{}", addon.id),
                        "Unrecognized Postgres plan tier",
                        format!(
                            "Heroku Postgres add-on {} on app {} reports unrecognized plan '{}'; Continuous Protection Rollback support cannot be confirmed from documented Heroku Postgres plans.",
                            addon.name, app.name, addon.plan_name
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
            }
        }
    }

    for (team_id, err) in &inputs.team_addons_errors {
        coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(*err));
        facts.push(ctx.error_obs(
            format!("gap-team-addons-{team_id}"),
            &format!("GET /teams/{team_id}/addons"),
            "Team admin role with OAuth scope read",
            *err,
        ));
    }

    let total = compliant.saturating_add(failed).saturating_add(undecided);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Production Heroku Postgres Rollback eligibility",
            format!(
                "Inspected {total} production Postgres add-on(s): {compliant} Rollback-capable (Standard+), {failed} Essential/entry without Rollback, {undecided} unrecognized. Note: PGBackups schedules and restore tests remain manual evidence."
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
        POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated Rollback tier across {total} production Postgres add-on(s) ({failed} failed)."),
    );
    failures.attach(result)
}

/// Rule 24: `heroku-postgres-high-availability-tier`
pub(crate) fn eval_postgres_high_availability(ctx: &EvalContext<'_>) -> CheckResult {
    eval_postgres_high_availability_for(ctx, POSTGRES_HIGH_AVAILABILITY_TIER)
}

pub(crate) fn eval_postgres_high_availability_for(
    ctx: &EvalContext<'_>,
    rule: RuleIdentity,
) -> CheckResult {
    let is_v1 = rule.version.ends_with("@1");
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "addons".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }
    for (app_id, err) in &inputs.app_addons_errors {
        coverage = coverage.and(!inputs.app_addons.is_empty(), coverage_reason(*err));
        facts.push(ctx.error_obs(
            format!("gap-addons-{app_id}"),
            &format!("GET /apps/{app_id}/addons"),
            "Team admin or App Deploy/Operate permission with OAuth scope read",
            *err,
        ));
    }
    for (team_id, err) in &inputs.team_addons_errors {
        coverage = coverage.and(!inputs.team_addons.is_empty(), coverage_reason(*err));
        let team_hint = if is_v1 {
            "Team admin or App Deploy/Operate permission with OAuth scope read"
        } else {
            "Team admin role with OAuth scope read"
        };
        facts.push(ctx.error_obs(
            format!("gap-team-addons-{team_id}"),
            &format!("GET /teams/{team_id}/addons"),
            team_hint,
            *err,
        ));
    }

    let all_addons = ctx.all_addons();
    let pg_addons: Vec<&Addon> = all_addons
        .iter()
        .filter(|addon| {
            addon
                .addon_service_name
                .trim()
                .eq_ignore_ascii_case("heroku-postgresql")
        })
        .collect();
    let workspace_has_ha_pg = pg_addons.iter().any(|addon| {
        matches!(
            classify_postgres_plan(&plan_tier(&addon.plan_name)),
            PostgresPlanClass::Premium | PostgresPlanClass::Private | PostgresPlanClass::Shield
        )
    });
    let unknown_pg_plans: Vec<&Addon> = pg_addons
        .iter()
        .copied()
        .filter(|addon| {
            classify_postgres_plan(&plan_tier(&addon.plan_name)) == PostgresPlanClass::Unknown
        })
        .collect();
    if !workspace_has_ha_pg {
        if !unknown_pg_plans.is_empty() {
            for addon in &unknown_pg_plans {
                facts.push(ctx.obs(
                    format!("unknown-pg-ha-plan-{}", addon.id),
                    "Unrecognized Postgres plan tier",
                    format!(
                        "Heroku Postgres add-on {} reports unrecognized plan '{}'; multi-AZ High Availability cannot be confirmed from documented Heroku Postgres plans.",
                        addon.name, addon.plan_name
                    ),
                    format!("{SOURCE}, add-on {}", addon.name),
                ));
            }
            return ctx.finish(
                rule,
                scope,
                coverage,
                Outcome::InsufficientEvidence,
                facts,
                "Workspace Heroku Postgres plan(s) could not be classified for High Availability.",
            );
        }
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-ha-postgres",
                "HA-capable Postgres tier not provisioned",
                "No Premium, Private, or Shield Heroku Postgres database is provisioned in this workspace (paid-tier gated).",
                SOURCE,
            ));
        }
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Workspace has no HA-capable Heroku Postgres tier provisioned.",
        );
    }

    if ctx.params.require_production_ha == Some(false) {
        facts.push(ctx.obs(
            "ha-not-required",
            "Production HA opted out",
            "Operator set requireProductionHa to false.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::NotApplicable,
            facts,
            "requireProductionHa is false.",
        );
    }

    let mut missing_params = Vec::new();
    let mut blocking_settings: Vec<&str> = Vec::new();
    let prod_list = ctx
        .params
        .production_apps
        .as_deref()
        .filter(|list| !list.is_empty());
    if prod_list.is_none() {
        missing_params.push("productionApps");
        blocking_settings.push("Production apps");
    }
    if ctx.params.require_production_ha.is_none() {
        missing_params.push("requireProductionHa");
        blocking_settings.push("Require production Postgres HA");
    }
    if !missing_params.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameters",
            "Parameters not configured",
            format!(
                "Configure {} to evaluate production Heroku Postgres High Availability.",
                missing_params.join(", ")
            ),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Required parameters for Postgres High Availability are unset.",
            &blocking_settings,
        );
    }

    let prod_list = prod_list.unwrap_or(&[]);
    let exempt = ctx.params.exempt_addons.as_deref().unwrap_or(&[]);
    let prod_apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| EvalContext::matches_app(&app.id, &app.name, prod_list))
        .collect();

    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut exempted = 0u32;

    for app in &prod_apps {
        if !inputs.app_addons.contains_key(&app.id)
            && !inputs.app_addons_errors.contains_key(&app.id)
        {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            facts.push(ctx.obs(
                format!("missing-addons-{}", app.id),
                "App add-ons unread",
                format!("Add-ons were not returned for production app {}.", app.name),
                format!("{SOURCE}, app {}", app.name),
            ));
        }
        for addon in pg_addons
            .iter()
            .copied()
            .filter(|addon| addon_belongs_to_app(addon, app))
        {
            if !is_v1 && is_exempt_addon(addon, exempt) {
                exempted = exempted.saturating_add(1);
                continue;
            }
            let tier = plan_tier(&addon.plan_name);
            match classify_postgres_plan(&tier) {
                PostgresPlanClass::Unknown => {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("unknown-pg-ha-{}", addon.id),
                        "Unrecognized Postgres plan tier",
                        format!(
                            "Add-on {} on app {} uses plan '{}', whose multi-AZ High Availability status cannot be determined from documented Heroku Postgres plans.",
                            addon.name, app.name, addon.plan_name
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
                PostgresPlanClass::Premium
                | PostgresPlanClass::Private
                | PostgresPlanClass::Shield => match addon.state.as_deref() {
                    Some(st) if st.eq_ignore_ascii_case("provisioned") => {
                        compliant = compliant.saturating_add(1);
                    }
                    Some(state) => {
                        failures.add("addon", &addon.id, &addon.name);
                        failed = failed.saturating_add(1);
                        facts.push(ctx.obs(
                            format!("fail-pg-state-{}", addon.id),
                            "Postgres HA add-on not provisioned",
                            format!(
                                "Add-on {} ({}) on app {} is in state '{state}' rather than 'provisioned'.",
                                addon.name, addon.plan_name, app.name
                            ),
                            format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                        ));
                    }
                    None => {
                        undecided = undecided.saturating_add(1);
                        coverage = coverage.and(
                            compliant > 0 || failed > 0,
                            CoverageReason::SourceUnavailable,
                        );
                        facts.push(ctx.obs(
                            format!("undecided-pg-state-{}", addon.id),
                            "Postgres add-on state missing",
                            format!(
                                "Add-on {} ({}) on app {} omitted its provisioning state.",
                                addon.name, addon.plan_name, app.name
                            ),
                            format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                        ));
                    }
                },
                PostgresPlanClass::Essential | PostgresPlanClass::Standard => {
                    failures.add("addon", &addon.id, &addon.name);
                    failed = failed.saturating_add(1);
                    let (label, detail) = if is_v1 {
                        (
                            "Production Postgres lacks multi-AZ High Availability",
                            format!(
                                "Heroku Postgres add-on {} on production app {} runs on '{}' (Essential/Standard tiers lack automatic multi-AZ HA failover).",
                                addon.name, app.name, addon.plan_name
                            ),
                        )
                    } else {
                        (
                            "Production Postgres lacks HA-eligible Classic plan tier",
                            format!(
                                "Heroku Postgres add-on {} on production app {} runs on '{}' (Essential/Standard tiers are not HA-eligible Classic plans; exempt known read followers via exemptAddons).",
                                addon.name, app.name, addon.plan_name
                            ),
                        )
                    };
                    facts.push(ctx.obs(
                        format!("fail-pg-ha-{}", addon.id),
                        label,
                        detail,
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
            }
        }
    }

    let total = compliant.saturating_add(failed).saturating_add(undecided);
    let (summary_label, summary_detail, description) = if is_v1 {
        (
            "Production Postgres High Availability summary",
            format!(
                "Inspected {total} production Postgres add-on(s): {compliant} classic HA, {failed} non-HA, {undecided} undecided."
            ),
            format!("Evaluated Postgres HA across {total} production add-on(s) ({failed} non-HA)."),
        )
    } else {
        (
            "Production Postgres HA-eligible tier summary",
            format!(
                "Inspected {total} non-exempt Classic production Postgres add-on(s) ({exempted} exempted via exemptAddons): {compliant} HA-eligible (Premium/Private/Shield, provisioned), {failed} non-HA, {undecided} undecided. Note: Platform API v3 /addons cannot distinguish read followers (which lack standby failover until unfollowed) or verify live HA Status (run heroku pg:info for live failover verification)."
            ),
            format!(
                "Evaluated HA-eligible Classic Postgres tier across {total} non-exempt production add-on(s) ({exempted} exempted, {failed} non-HA)."
            ),
        )
    };
    facts.insert(0, ctx.obs("summary", summary_label, summary_detail, SOURCE));

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || total == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(rule, scope, coverage, outcome, facts, description);
    failures.attach(result)
}

/// Rule 25: `heroku-kvs-persistence-and-ha-tier`
pub(crate) fn eval_kvs_persistence_and_ha(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec!["apps".to_owned(), "addons".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }
    for (app_id, err) in &inputs.app_addons_errors {
        coverage = coverage.and(!inputs.app_addons.is_empty(), coverage_reason(*err));
        facts.push(ctx.error_obs(
            format!("gap-addons-{app_id}"),
            &format!("GET /apps/{app_id}/addons"),
            "Team admin or App Deploy/Operate permission with OAuth scope read",
            *err,
        ));
    }
    for (team_id, err) in &inputs.team_addons_errors {
        coverage = coverage.and(!inputs.team_addons.is_empty(), coverage_reason(*err));
        facts.push(ctx.error_obs(
            format!("gap-team-addons-{team_id}"),
            &format!("GET /teams/{team_id}/addons"),
            "Team admin role with OAuth scope read",
            *err,
        ));
    }

    let all_addons = ctx.all_addons();
    let kvs_addons: Vec<&Addon> = all_addons
        .iter()
        .filter(|addon| {
            addon
                .addon_service_name
                .trim()
                .eq_ignore_ascii_case("heroku-redis")
        })
        .collect();
    let workspace_has_paid_kvs = kvs_addons.iter().any(|addon| {
        matches!(
            classify_kvs_plan(&plan_tier(&addon.plan_name)),
            KvsPlanClass::Premium | KvsPlanClass::Private | KvsPlanClass::Shield
        )
    });
    let unknown_kvs_plans: Vec<&Addon> = kvs_addons
        .iter()
        .copied()
        .filter(|addon| classify_kvs_plan(&plan_tier(&addon.plan_name)) == KvsPlanClass::Unknown)
        .collect();

    if !workspace_has_paid_kvs {
        if !unknown_kvs_plans.is_empty() {
            for addon in &unknown_kvs_plans {
                facts.push(ctx.obs(
                    format!("unknown-kvs-plan-{}", addon.id),
                    "Unrecognized Key-Value Store plan tier",
                    format!(
                        "Heroku Key-Value Store add-on {} reports unrecognized plan '{}'; persistence and HA cannot be confirmed.",
                        addon.name, addon.plan_name
                    ),
                    format!("{SOURCE}, add-on {}", addon.name),
                ));
            }
            return ctx.finish(
                KVS_PERSISTENCE_AND_HA_TIER,
                scope,
                coverage,
                Outcome::InsufficientEvidence,
                facts,
                "Workspace Key-Value Store plan(s) could not be classified.",
            );
        }
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::OutOfLicence);
            facts.push(ctx.obs(
                "plan-no-paid-kvs",
                "Persistent/HA Key-Value Store plan not provisioned",
                "Workspace has no Premium, Private, or Shield Heroku Key-Value Store add-ons provisioned (paid-tier gated).",
                SOURCE,
            ));
        }
        return ctx.finish(
            KVS_PERSISTENCE_AND_HA_TIER,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Workspace has no paid persistent/HA Key-Value Store plan provisioned.",
        );
    }

    let mut missing_params = Vec::new();
    let mut blocking_settings: Vec<&str> = Vec::new();
    let prod_list = ctx
        .params
        .production_apps
        .as_deref()
        .filter(|list| !list.is_empty());
    if prod_list.is_none() {
        missing_params.push("productionApps");
        blocking_settings.push("Production apps");
    }
    let ephemeral = ctx.params.ephemeral_cache_addons.as_deref();
    if ephemeral.is_none() {
        missing_params.push("ephemeralCacheAddons");
        blocking_settings.push("Ephemeral cache add-ons");
    }
    if !missing_params.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameters",
            "Parameters not configured",
            format!(
                "Configure {} (use an empty list for ephemeralCacheAddons when all production KVS instances are stateful).",
                missing_params.join(", ")
            ),
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            KVS_PERSISTENCE_AND_HA_TIER,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Required Key-Value Store parameters are unset.",
            &blocking_settings,
        );
    }

    let prod_list = prod_list.unwrap_or(&[]);
    let ephemeral = ephemeral.unwrap_or(&[]);
    let prod_apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| EvalContext::matches_app(&app.id, &app.name, prod_list))
        .collect();

    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut skipped_ephemeral = 0u32;

    for app in &prod_apps {
        if !inputs.app_addons.contains_key(&app.id)
            && !inputs.app_addons_errors.contains_key(&app.id)
        {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            facts.push(ctx.obs(
                format!("missing-addons-{}", app.id),
                "App add-ons unread",
                format!("Add-ons were not returned for production app {}.", app.name),
                format!("{SOURCE}, app {}", app.name),
            ));
        }
        for addon in kvs_addons
            .iter()
            .copied()
            .filter(|addon| addon_belongs_to_app(addon, app))
        {
            if is_exempt_addon(addon, ephemeral) {
                skipped_ephemeral = skipped_ephemeral.saturating_add(1);
                continue;
            }
            let tier = plan_tier(&addon.plan_name);
            match classify_kvs_plan(&tier) {
                KvsPlanClass::Premium | KvsPlanClass::Private | KvsPlanClass::Shield => {
                    match addon.state.as_deref() {
                        Some(st) if st.eq_ignore_ascii_case("provisioned") => {
                            compliant = compliant.saturating_add(1);
                        }
                        Some(state) => {
                            failures.add("addon", &addon.id, &addon.name);
                            failed = failed.saturating_add(1);
                            facts.push(ctx.obs(
                                format!("fail-kvs-{}", addon.id),
                                "Production Key-Value Store not provisioned",
                                format!(
                                    "Heroku Key-Value Store add-on {} on production app {} runs on plan '{}' in state '{state}' rather than 'provisioned'.",
                                    addon.name, app.name, addon.plan_name
                                ),
                                format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                            ));
                        }
                        None => {
                            undecided = undecided.saturating_add(1);
                            coverage = coverage.and(
                                compliant > 0 || failed > 0,
                                CoverageReason::SourceUnavailable,
                            );
                            facts.push(ctx.obs(
                                format!("undecided-kvs-state-{}", addon.id),
                                "Key-Value Store add-on state missing",
                                format!(
                                    "Heroku Key-Value Store add-on {} ({}) on app {} omitted its provisioning state.",
                                    addon.name, addon.plan_name, app.name
                                ),
                                format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                            ));
                        }
                    }
                }
                KvsPlanClass::Entry => {
                    failures.add("addon", &addon.id, &addon.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-kvs-{}", addon.id),
                        "Production Key-Value Store lacks persistence or HA",
                        format!(
                            "Heroku Key-Value Store add-on {} on production app {} runs on plan '{}' (state {:?}) instead of a provisioned Premium, Private, or Shield plan.",
                            addon.name, app.name, addon.plan_name, addon.state
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
                KvsPlanClass::Unknown => {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("unknown-kvs-plan-{}", addon.id),
                        "Unrecognized Key-Value Store plan tier",
                        format!(
                            "Heroku Key-Value Store add-on {} on app {} reports unrecognized plan '{}'; persistence and HA cannot be confirmed.",
                            addon.name, app.name, addon.plan_name
                        ),
                        format!("{SOURCE}, app {} add-on {}", app.name, addon.name),
                    ));
                }
            }
        }
    }

    let total = compliant.saturating_add(failed).saturating_add(undecided);
    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Production Key-Value Store persistence & HA summary",
            format!(
                "Inspected {total} stateful production KVS add-on(s) ({skipped_ephemeral} ephemeral exempted): {compliant} persistent/HA, {failed} mini/non-HA, {undecided} undecided."
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 {
        Outcome::InsufficientEvidence
    } else if total == 0 && skipped_ephemeral > 0 {
        Outcome::NotApplicable
    } else if total == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        KVS_PERSISTENCE_AND_HA_TIER,
        scope,
        coverage,
        outcome,
        facts,
        format!("Evaluated Key-Value Store tiers across {total} production instance(s) ({failed} failed)."),
    );
    failures.attach(result)
}

/// Rule 26: `heroku-apps-supported-stack`
pub(crate) fn eval_apps_supported_stack(ctx: &EvalContext<'_>) -> CheckResult {
    eval_apps_supported_stack_for(ctx, APPS_SUPPORTED_STACK)
}

pub(crate) fn eval_apps_supported_stack_for(
    ctx: &EvalContext<'_>,
    rule: RuleIdentity,
) -> CheckResult {
    let is_v1 = rule.version.ends_with("@1");
    let inputs = ctx.inputs;
    let scope = vec!["stacks".to_owned(), "apps".to_owned()];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.stacks_error {
        coverage = coverage.and(!inputs.stacks.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-stacks", "GET /stacks", "OAuth scope read", err));
    }
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    if inputs.stacks.is_empty() {
        if coverage.state() == CoverageState::Complete {
            coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
            facts.push(ctx.obs(
                "missing-stacks",
                "Stacks catalog empty",
                "GET /stacks returned no stack lifecycle entries.",
                SOURCE,
            ));
        }
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Heroku stacks catalog could not be read.",
        );
    }

    let active_apps = ctx.active_apps();
    if active_apps.is_empty() {
        facts.push(ctx.obs(
            "no-active-apps",
            "No active apps",
            "No active Heroku apps exist to evaluate stack support.",
            SOURCE,
        ));
        return ctx.finish(
            rule,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No active Heroku apps found.",
        );
    }

    let stack_states: BTreeMap<String, String> = inputs
        .stacks
        .iter()
        .map(|stack| {
            (
                stack.name.trim().to_ascii_lowercase(),
                stack.state.trim().to_ascii_lowercase(),
            )
        })
        .collect();
    let fail_deprecated = ctx.params.fail_on_deprecated_stack;

    let mut supported = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut missing_deprecated_policy = false;

    for app in &active_apps {
        let Some(runtime_stack) = app
            .stack
            .as_deref()
            .map(|val| val.trim().to_ascii_lowercase())
            .filter(|val| !val.is_empty())
        else {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("unknown-stack-{}", app.id),
                "Stack metadata missing",
                format!("Active app {} omitted stack.name.", app.name),
                format!("{SOURCE}, app {}", app.name),
            ));
            continue;
        };

        if is_v1
            && OPAQUE_IMAGE_STACKS
                .iter()
                .any(|opaque| runtime_stack == *opaque)
        {
            undecided = undecided.saturating_add(1);
            facts.push(ctx.obs(
                format!("opaque-stack-{}", app.id),
                "Base OS image unreadable via API",
                format!(
                    "Active app {} runs on stack '{runtime_stack}', whose underlying OS base image is defined outside Platform API v3.",
                    app.name
                ),
                format!("{SOURCE}, app {}", app.name),
            ));
            continue;
        }

        let mut stacks_to_check = vec![("stack", runtime_stack.as_str())];
        let build_stack = app
            .build_stack
            .as_deref()
            .map(|val| val.trim().to_ascii_lowercase())
            .filter(|val| !val.is_empty());
        if let Some(ref bstack) = build_stack
            && bstack != &runtime_stack
        {
            stacks_to_check.push(("build_stack", bstack.as_str()));
        }

        let mut app_failed = false;
        let mut app_undecided = false;
        for (field, name) in stacks_to_check {
            if !is_v1 && OPAQUE_IMAGE_STACKS.contains(&name) {
                app_undecided = true;
                facts.push(ctx.obs(
                    format!("opaque-stack-{field}-{}", app.id),
                    "Base OS image unreadable via API",
                    format!(
                        "Active app {} uses {field} '{name}', which relies on an opaque container/CNB base image defined outside Platform API v3.",
                        app.name
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
                continue;
            }
            match stack_states.get(name).map(String::as_str) {
                None => {
                    app_failed = true;
                    facts.push(ctx.obs(
                        format!("fail-eol-{field}-{}", app.id),
                        "End-of-life stack",
                        format!(
                            "Active app {} uses {field} '{name}', which is absent from GET /stacks (end-of-life).",
                            app.name
                        ),
                        format!("{SOURCE}, app {}", app.name),
                    ));
                }
                Some("deprecated") => match fail_deprecated {
                    Some(true) => {
                        app_failed = true;
                        facts.push(ctx.obs(
                            format!("fail-deprecated-{field}-{}", app.id),
                            "Deprecated stack",
                            format!(
                                "Active app {} uses deprecated {field} '{name}' while failOnDeprecatedStack is true.",
                                app.name
                            ),
                            format!("{SOURCE}, app {}", app.name),
                        ));
                    }
                    Some(false) => {}
                    None => {
                        app_undecided = true;
                        missing_deprecated_policy = true;
                        let observed = coverage.state() != CoverageState::Unknown;
                        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                        facts.push(ctx.obs(
                            format!("undecided-deprecated-{field}-{}", app.id),
                            "Deprecated stack policy unset",
                            format!(
                                "Active app {} uses deprecated {field} '{name}', and failOnDeprecatedStack is not configured.",
                                app.name
                            ),
                            "Open Compliance Heroku parameters",
                        ));
                    }
                },
                Some("public" | "beta") => {}
                Some(other) => {
                    app_undecided = true;
                    facts.push(ctx.obs(
                        format!("unknown-state-{field}-{}", app.id),
                        "Unknown stack state",
                        format!(
                            "Active app {} uses {field} '{name}' with unrecognized stack state '{other}'.",
                            app.name
                        ),
                        format!("{SOURCE}, app {}", app.name),
                    ));
                }
            }
        }
        failures.incomplete |= app_undecided;
        if app_failed {
            failures.add("app", &app.id, &app.name);
            failed = failed.saturating_add(1);
        } else if app_undecided {
            undecided = undecided.saturating_add(1);
        } else {
            supported = supported.saturating_add(1);
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Heroku stack lifecycle summary",
            format!(
                "Checked {} active app(s): {supported} on supported stacks, {failed} on EOL/deprecated stacks, {undecided} undecided (cnb/container/policy).",
                active_apps.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || supported == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let blocking_settings: &[&str] = if missing_deprecated_policy {
        &["Fail on deprecated stacks"]
    } else {
        &[]
    };
    failures.incomplete |= undecided > 0;
    let result = ctx.finish_with_blocking_settings(
        rule,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated OS stack lifecycle across {} active app(s) ({failed} unsupported).",
            active_apps.len()
        ),
        blocking_settings,
    );
    failures.attach(result)
}

/// Rule 27: `heroku-apps-log-drains-configured-and-encrypted`
pub(crate) fn eval_apps_log_drains(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "apps".to_owned(),
        "log-drains".to_owned(),
        "telemetry-drains".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    let mut failures = Failures::default();
    let mut facts = Vec::new();

    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), coverage_reason(err));
        facts.push(ctx.error_obs("gap-apps", "GET /apps", "OAuth scope read", err));
    }

    let Some(prod_list) = ctx
        .params
        .production_apps
        .as_deref()
        .filter(|list| !list.is_empty())
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push(ctx.obs(
            "missing-parameter",
            "Production apps not configured",
            "Configure productionApps to identify apps required to forward logs over encrypted, certificate-verified drains.",
            "Open Compliance Heroku parameters",
        ));
        return ctx.finish_with_blocking_settings(
            APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "productionApps is not configured.",
            &["Production apps"],
        );
    };

    let prod_apps: Vec<App> = ctx
        .active_apps()
        .into_iter()
        .filter(|app| EvalContext::matches_app(&app.id, &app.name, prod_list))
        .collect();
    if prod_apps.is_empty() {
        facts.push(ctx.obs(
            "no-prod-apps",
            "No matching production apps",
            "No active Heroku apps matched productionApps.",
            SOURCE,
        ));
        return ctx.finish(
            APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No active apps matched productionApps.",
        );
    }

    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;

    for app in &prod_apps {
        if is_fir(app.generation.as_deref()) {
            let app_err = inputs.app_telemetry_drains_errors.get(&app.id).copied();
            let space_id = app.space.as_ref().map(|space| space.id.as_str());
            let space_err =
                space_id.and_then(|sid| inputs.space_telemetry_drains_errors.get(sid).copied());
            if let Some(err) = app_err {
                coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
                facts.push(ctx.error_obs(
                    format!("gap-telemetry-app-{}", app.id),
                    &format!("GET /apps/{}/telemetry-drains", app.name),
                    "Team admin or App Manage permission with OAuth scope read",
                    err,
                ));
            }
            if let Some(err) = space_err {
                coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
                facts.push(ctx.error_obs(
                    format!("gap-telemetry-space-{}", app.id),
                    &format!(
                        "GET /spaces/{}/telemetry-drains",
                        space_id.unwrap_or("unknown")
                    ),
                    "Team admin or Private Space permission with OAuth scope read",
                    err,
                ));
            }
            let mut drains = Vec::new();
            let mut missing_surface = false;
            if let Some(list) = inputs.app_telemetry_drains.get(&app.id) {
                drains.extend(list.iter());
            } else if app_err.is_none() {
                missing_surface = true;
                coverage = coverage.and(
                    compliant > 0 || failed > 0,
                    CoverageReason::SourceUnavailable,
                );
                facts.push(ctx.obs(
                    format!("missing-telemetry-app-{}", app.id),
                    "App telemetry drains unread",
                    format!(
                        "Telemetry drains were not returned for Fir app {}.",
                        app.name
                    ),
                    format!("{SOURCE}, app {}", app.name),
                ));
            }
            if let Some(sid) = space_id {
                if let Some(list) = inputs.space_telemetry_drains.get(sid) {
                    drains.extend(list.iter());
                } else if space_err.is_none() {
                    missing_surface = true;
                    coverage = coverage.and(
                        compliant > 0 || failed > 0,
                        CoverageReason::SourceUnavailable,
                    );
                    facts.push(ctx.obs(
                        format!("missing-telemetry-space-{}", app.id),
                        "Space telemetry drains unread",
                        format!("Telemetry drains were not returned for Fir space {sid}."),
                        format!("{SOURCE}, space {sid}"),
                    ));
                }
            }
            let log_drains: Vec<_> = drains
                .into_iter()
                .filter(|drain| {
                    drain
                        .signals
                        .iter()
                        .any(|sig| sig.trim().eq_ignore_ascii_case("logs"))
                })
                .collect();
            if log_drains.is_empty() {
                if app_err.is_none() && space_err.is_none() && !missing_surface {
                    failures.add("app", &app.id, &app.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-no-fir-logs-{}", app.id),
                        "Fir app has no log telemetry drain",
                        format!(
                            "Fir production app {} has no app-level or space-level OpenTelemetry drain exporting 'logs' (Fir retains zero log history).",
                            app.name
                        ),
                        format!("{SOURCE}, app {} telemetry drains", app.name),
                    ));
                }
                continue;
            }
            let mut insecure = false;
            for drain in &log_drains {
                if drain.exporter_scheme.as_deref() != Some("https") {
                    insecure = true;
                    facts.push(ctx.obs(
                        format!("fail-fir-plaintext-{}-{}", app.id, drain.id),
                        "Unencrypted Fir telemetry drain",
                        format!(
                            "Fir app {} telemetry drain {} exports logs over non-HTTPS endpoint {}.",
                            app.name,
                            drain.id,
                            drain
                                .exporter_redacted_endpoint
                                .as_deref()
                                .unwrap_or("<missing>")
                        ),
                        format!("{SOURCE}, app {} telemetry drain {}", app.name, drain.id),
                    ));
                }
            }
            if insecure {
                failures.add("app", &app.id, &app.name);
                failed = failed.saturating_add(1);
            } else {
                compliant = compliant.saturating_add(1);
            }
            continue;
        }

        // Cedar app
        if let Some(err) = inputs.app_log_drains_errors.get(&app.id).copied() {
            coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-log-drains-{}", app.id),
                &format!("GET /apps/{}/log-drains", app.name),
                "Team admin or App Manage permission with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(drains) = inputs.app_log_drains.get(&app.id) else {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        if drains.is_empty() {
            match app
                .space
                .as_ref()
                .map(|space| (space.name.as_str(), space.shield))
            {
                Some((space_name, Some(true))) => {
                    undecided = undecided.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("shield-space-logging-{}", app.id),
                        "Shield Space logging requires manual CLI verification",
                        format!(
                            "App {} runs in Shield Private Space {space_name} with zero app-level drains; Shield Private Space Logging disables per-app drains and the space-level drain endpoint requires undocumented version=3.dogwood (verify via heroku drains:get --space).",
                            app.name
                        ),
                        format!("{SOURCE}, app {} log drains", app.name),
                    ));
                }
                Some((space_name, None)) => {
                    undecided = undecided.saturating_add(1);
                    coverage = coverage.and(
                        compliant > 0 || failed > 0,
                        CoverageReason::SourceUnavailable,
                    );
                    facts.push(ctx.obs(
                        format!("unknown-space-shield-logging-{}", app.id),
                        "Private Space shield status missing",
                        format!(
                            "App {} runs in Private Space {space_name} with zero app-level drains, and Heroku omitted space.shield so Shield Private Space Logging cannot be ruled out.",
                            app.name
                        ),
                        format!("{SOURCE}, app {} log drains", app.name),
                    ));
                }
                _ => {
                    failures.add("app", &app.id, &app.name);
                    failed = failed.saturating_add(1);
                    facts.push(ctx.obs(
                        format!("fail-no-drains-{}", app.id),
                        "Production app has no log drain",
                        format!(
                            "Cedar production app {} has zero log drains (Logplex retains only 1,500 lines for 1 week).",
                            app.name
                        ),
                        format!("{SOURCE}, app {} log drains", app.name),
                    ));
                }
            }
            continue;
        }

        let mut app_bad = false;
        for drain in drains {
            let encrypted_scheme = matches!(drain.scheme.as_str(), "https" | "syslog+tls");
            if !encrypted_scheme || drain.has_insecure_fragment {
                app_bad = true;
                facts.push(ctx.obs(
                    format!("fail-drain-{}-{}", app.id, drain.id),
                    "Unencrypted or unverified log drain",
                    format!(
                        "App {} log drain {} uses {} ({}).",
                        app.name,
                        drain.id,
                        drain.redacted_url,
                        if drain.has_insecure_fragment {
                            "TLS verification disabled via #insecure"
                        } else {
                            "plaintext transport scheme"
                        }
                    ),
                    format!("{SOURCE}, app {} log drain {}", app.name, drain.id),
                ));
            } else {
                facts.push(ctx.obs(
                    format!("ok-drain-{}-{}", app.id, drain.id),
                    "Encrypted log drain",
                    format!(
                        "App {} forwards logs over {}.",
                        app.name, drain.redacted_url
                    ),
                    format!("{SOURCE}, app {} log drain {}", app.name, drain.id),
                ));
            }
        }
        if app_bad {
            failures.add("app", &app.id, &app.name);
            failed = failed.saturating_add(1);
        } else {
            compliant = compliant.saturating_add(1);
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Production log drains summary",
            format!(
                "Checked {} production app(s): {compliant} compliant, {failed} missing/insecure, {undecided} Shield space manual verification.",
                prod_apps.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || compliant == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    failures.incomplete |= undecided > 0;
    let result = ctx.finish(
        APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated log/telemetry drains on {} production app(s) ({failed} failed).",
            prod_apps.len()
        ),
    );
    failures.attach(result)
}

/// Rule 28: `heroku-team-addon-controls-enforced`
pub(crate) fn eval_team_addon_controls(ctx: &EvalContext<'_>) -> CheckResult {
    let inputs = ctx.inputs;
    let scope = vec![
        "teams".to_owned(),
        "team-preferences".to_owned(),
        "allowed-addon-services".to_owned(),
        "team-addons".to_owned(),
    ];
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
                "Heroku Teams required",
                "Team Add-on Controls allowlisting is available only on Heroku Teams and Enterprise Teams.",
                SOURCE,
            ));
        }
        return ctx.finish(
            TEAM_ADDON_CONTROLS_ENFORCED,
            scope,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No Heroku Teams exist to evaluate Add-on Controls.",
        );
    }

    let fail_exceptions = ctx.params.fail_on_allowlist_exceptions;
    let mut compliant = 0u32;
    let mut failed = 0u32;
    let mut undecided = 0u32;
    let mut missing_allowlist_policy = false;

    for team in &inputs.teams {
        if let Some(err) = inputs.team_preferences_errors.get(&team.id).copied() {
            coverage = coverage.and(compliant > 0 || failed > 0, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-prefs-{}", team.id),
                &format!("GET /teams/{}/preferences", team.name),
                "Team viewer role with OAuth scope read",
                err,
            ));
            continue;
        }
        let Some(prefs) = inputs.team_preferences.get(&team.id) else {
            coverage = coverage.and(
                compliant > 0 || failed > 0,
                CoverageReason::SourceUnavailable,
            );
            continue;
        };
        match prefs.addons_controls {
            Some(true) => {}
            Some(false) => {
                failures.add("team", &team.id, &team.name);
                failed = failed.saturating_add(1);
                facts.push(ctx.obs(
                    format!("fail-addon-controls-off-{}", team.id),
                    "Team Add-on Controls disabled",
                    format!("Team {} has addons-controls set to false.", team.name),
                    format!("{SOURCE}, team {} preferences", team.name),
                ));
                continue;
            }
            None => {
                // `addons-controls` is `['boolean', 'null']` in https://api.heroku.com/schema.
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(
                    compliant > 0 || failed > 0,
                    CoverageReason::SourceUnavailable,
                );
                facts.push(ctx.obs(
                    format!("undecided-addon-controls-{}", team.id),
                    "Team Add-on Controls state missing",
                    format!(
                        "Team {} omitted addons-controls in GET /teams/{}/preferences.",
                        team.name, team.name
                    ),
                    format!("{SOURCE}, team {} preferences", team.name),
                ));
                continue;
            }
        }

        if fail_exceptions == Some(false) {
            compliant = compliant.saturating_add(1);
            continue;
        }

        let allowed_err = inputs
            .team_allowed_addon_services_errors
            .get(&team.id)
            .copied();
        let addons_err = inputs.team_addons_errors.get(&team.id).copied();
        if let Some(err) = allowed_err {
            coverage = coverage.and(true, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-allowed-addons-{}", team.id),
                &format!("GET /teams/{}/allowed-addon-services", team.name),
                "Team admin role with OAuth scope read",
                err,
            ));
        }
        if let Some(err) = addons_err {
            coverage = coverage.and(true, coverage_reason(err));
            facts.push(ctx.error_obs(
                format!("gap-team-addons-{}", team.id),
                &format!("GET /teams/{}/addons", team.name),
                "Team admin role with OAuth scope read",
                err,
            ));
        }
        if allowed_err.is_some() || addons_err.is_some() {
            continue;
        }

        let (Some(allowed), Some(addons)) = (
            inputs.team_allowed_addon_services.get(&team.id),
            inputs.team_addons.get(&team.id),
        ) else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            continue;
        };

        let allowed_ids: BTreeSet<&str> = allowed.iter().map(|svc| svc.id.as_str()).collect();
        let allowed_names: BTreeSet<String> = allowed
            .iter()
            .map(|svc| svc.name.trim().to_ascii_lowercase())
            .collect();
        let exceptions: Vec<&Addon> = addons
            .iter()
            .filter(|addon| {
                let service_lc = addon.addon_service_name.trim().to_ascii_lowercase();
                !allowed_ids.contains(addon.addon_service_id.as_str())
                    && !allowed_names.contains(&service_lc)
            })
            .collect();

        if exceptions.is_empty() {
            compliant = compliant.saturating_add(1);
        } else {
            match fail_exceptions {
                Some(true) => {
                    failed = failed.saturating_add(1);
                    for addon in exceptions {
                        failures.add("addon", &addon.id, &addon.name);
                        facts.push(ctx.obs(
                            format!("fail-addon-exception-{}-{}", team.id, addon.id),
                            "Provisioned add-on outside team allowlist",
                            format!(
                                "Team {} add-on {} ({}) on app {} is not in allowed-addon-services.",
                                team.name,
                                addon.name,
                                addon.addon_service_name,
                                addon.app_name.as_deref().unwrap_or("unknown")
                            ),
                            format!("{SOURCE}, team {} add-on {}", team.name, addon.name),
                        ));
                    }
                }
                Some(false) => {
                    compliant = compliant.saturating_add(1);
                }
                None => {
                    undecided = undecided.saturating_add(1);
                    missing_allowlist_policy = true;
                    let observed = coverage.state() != CoverageState::Unknown;
                    coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                    facts.push(ctx.obs(
                        format!("undecided-addon-exceptions-{}", team.id),
                        "Allowlist exceptions policy unset",
                        format!(
                            "Team {} enables addons-controls but has {} provisioned add-on(s) outside allowed-addon-services; configure failOnAllowlistExceptions.",
                            team.name,
                            exceptions.len()
                        ),
                        "Open Compliance Heroku parameters",
                    ));
                }
            }
        }
    }

    facts.insert(
        0,
        ctx.obs(
            "summary",
            "Team Add-on Controls summary",
            format!(
                "Checked {} Heroku Team(s): {compliant} compliant, {failed} failed, {undecided} undecided.",
                inputs.teams.len()
            ),
            SOURCE,
        ),
    );

    let outcome = if failed > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete || undecided > 0 || compliant == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let blocking_settings: &[&str] = if missing_allowlist_policy {
        &["Fail on add-on allowlist exceptions"]
    } else {
        &[]
    };
    failures.incomplete |= undecided > 0;
    let result = ctx.finish_with_blocking_settings(
        TEAM_ADDON_CONTROLS_ENFORCED,
        scope,
        coverage,
        outcome,
        facts,
        format!(
            "Evaluated Team Add-on Controls across {} Heroku Team(s) ({failed} failed).",
            inputs.teams.len()
        ),
        blocking_settings,
    );
    failures.attach(result)
}
