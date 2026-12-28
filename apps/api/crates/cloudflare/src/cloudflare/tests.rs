//! Unit tests for the Cloudflare client, all 10 Wave-1 rules, offline replay, plan gating,
//! permission classification, rate-limit backoff, pagination gaps, and secret hygiene.
//! No test calls Cloudflare.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use chrono::{Duration, NaiveDate, Utc};
use open_compliance_google_workspace::portable::digest;
use serde_json::{Value, json};

use super::{
    Config, Failure,
    client::{Cloudflare, Token},
    observe,
    rules::{
        self, ACCOUNT_2FA_ENFORCED, ACCOUNT_SETTINGS_READ, ACCOUNT_WAF_READ, ADMINS_2FA,
        ALL_MEMBERS_2FA, CLOUDFLARE_MANAGED_RULESET_ID, CLOUDFLARE_OWASP_RULESET_ID,
        LEAVERS_REMOVED, Outcome, RULES, Receipt, RuleSettings, SUPER_ADMIN_COUNT, SourceError,
        WAF_MANAGED_RULES_ENABLED, ZONE_READ, ZONE_SETTINGS_READ, ZONE_WAF_READ,
    },
    test_support::{
        ACCOUNT_ID, FakeCloudflare, MEMBER_ANA, Page, TOKEN, ZONE_FREE_ID, ZONE_PROD_ID,
        configured_settings, envelope, member_json, paged_envelope, token_file, waf_ruleset_json,
        waf_ruleset_json_with_expression, zone_json,
    },
};
use crate::{
    connector_contract::{
        CoverageReason, Outcome as ContractOutcome, Provider, health::HealthState, portable,
        untested::passes_once_stopped,
    },
    hr_roster::{Person, Recorded, Roster, Status},
};

const WORKSPACE: &str = "northwind";

fn sample_roster(people: Vec<Person>, complete: bool) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc::now() - Duration::hours(1),
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn person(id: &str, status: Status, end: Option<NaiveDate>, email: Option<&str>) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "ACTIVE",
            Status::Leaver => "TERMINATED",
            Status::NotStarted => "HIRED",
            Status::Other => "OTHER",
        }
        .to_owned(),
        start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 10).unwrap()),
        end_date: end,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn clean_roster() -> Recorded {
    let past = Utc::now().date_naive() - Duration::days(10);
    sample_roster(
        vec![
            person("p-ana", Status::Active, None, Some("ana@northwind.example")),
            person(
                "p-cleo",
                Status::Leaver,
                Some(past),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    )
}

async fn collect_with(
    fake: &FakeCloudflare,
    settings: &RuleSettings,
    roster: Option<&Recorded>,
) -> super::Collected {
    Harness::new(fake).collect(fake, settings, roster).await
}

struct Harness {
    _directory: tempfile::TempDir,
    config: std::sync::Arc<Config>,
}

impl Harness {
    fn new(fake: &FakeCloudflare) -> Self {
        let (_directory, file) = token_file();
        let config = Config::fixture(WORKSPACE, ACCOUNT_ID, fake.origin.clone(), file);
        Self { _directory, config }
    }

    async fn collect(
        &self,
        fake: &FakeCloudflare,
        settings: &RuleSettings,
        roster: Option<&Recorded>,
    ) -> super::Collected {
        if self.config.origin() == &fake.origin {
            observe(&self.config, settings, roster, super::deadline()).await
        } else {
            let config = self.config.with_origin(fake.origin.clone());
            observe(&config, settings, roster, super::deadline()).await
        }
    }
}

fn verify_all_portable(inputs: &rules::Inputs) {
    let checks = rules::results(WORKSPACE, inputs);
    assert_eq!(checks.len(), 10);
    let judged_ids: BTreeSet<&str> = rules::JUDGES.iter().map(|judge| judge.rule_id).collect();
    for check in &checks {
        let rule_id = check.collection().rule.id;
        if judged_ids.contains(rule_id) {
            assert!(
                !check.settings().is_empty(),
                "{rule_id} must record settings"
            );
        } else {
            assert!(
                check.settings().is_empty(),
                "{rule_id} is unparameterized and must not record settings"
            );
        }
        let bundle = portable::export(WORKSPACE, check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected_digest = digest(&bytes);
        let verified =
            portable::verify_judged(&bytes[..], &expected_digest, RULES, &rules::JUDGES).unwrap();
        assert_eq!(verified.outcome, check.outcome(), "{rule_id}");
        assert!(!String::from_utf8_lossy(&bytes).contains(TOKEN));
    }
}

#[tokio::test]
async fn passing_pro_account_passes_all_ten_checks_replays_offline_and_never_writes_or_leaks() {
    let fake = FakeCloudflare::start().await;
    let settings = configured_settings();
    let roster = clean_roster();
    let collected = collect_with(&fake, &settings, Some(&roster)).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());

    for rule in RULES {
        assert_eq!(
            collected.receipt.outcomes.get(rule.id),
            Some(&Outcome::Passed),
            "{}",
            rule.id
        );
    }

    // Strictly GET only; zero Logpush or deprecated endpoints.
    let requests = fake.requests();
    assert!(!requests.is_empty());
    for (method, path) in &requests {
        assert_eq!(method, "GET", "non-GET call to {path}");
        assert!(!path.contains("logpush"), "Logpush called: {path}");
        assert!(!path.contains("/firewall/rules"), "deprecated path: {path}");
        assert!(
            !path.contains("/firewall/waf/packages"),
            "deprecated path: {path}"
        );
        assert!(
            !path.ends_with("/settings"),
            "deprecated bulk settings path: {path}"
        );
    }

    // All 4 core permissions report granted.
    let granted = rules::granted(&collected.receipt.inputs);
    assert_eq!(
        granted,
        [
            (ACCOUNT_SETTINGS_READ, Some(true)),
            (ZONE_READ, Some(true)),
            (ZONE_SETTINGS_READ, Some(true)),
            (ZONE_WAF_READ, Some(true)),
        ]
    );

    // Offline receipt replay ignores mutated stored outcomes.
    let mut stored: Receipt =
        serde_json::from_value(serde_json::to_value(&collected.receipt).unwrap()).unwrap();
    for value in stored.outcomes.values_mut() {
        *value = Outcome::Failed;
    }
    assert_eq!(stored.replay(), Some(collected.receipt.outcomes.clone()));
    let mut unknown = stored.clone();
    unknown.receipt_version = "cloudflare-receipt@0".to_owned();
    assert_eq!(unknown.replay(), None);

    // Offline portable check export + verify_judged for all 10 rules.
    verify_all_portable(&collected.receipt.inputs);

    // A member returned without a status is neither absent nor active, and a zone returned
    // without one stays in the checks, because only active zones are asked for.
    let mut unstated = collected.receipt.inputs.clone();
    let mut member = unstated.members[0].clone();
    member.id = "mem-cleo".into();
    member.status = String::new();
    member.email = Some("cleo@northwind.example".into());
    member.user_email = None;
    member.two_factor_enabled = Some(false);
    unstated.members.push(member);
    unstated.zones[0].zone.status = String::new();
    unstated.zones[0].ssl.as_mut().unwrap().value = Some("full".into());
    verify_all_portable(&unstated);
    for check in rules::results(WORKSPACE, &unstated) {
        let id = check.collection().rule.id;
        let expected = if [
            ADMINS_2FA.id,
            ALL_MEMBERS_2FA.id,
            SUPER_ADMIN_COUNT.id,
            LEAVERS_REMOVED.id,
        ]
        .contains(&id)
        {
            assert_eq!(
                check.collection().coverage.reasons(),
                &[CoverageReason::NotStated],
                "{id}"
            );
            ContractOutcome::InsufficientEvidence
        } else if id == rules::SSL_MODE_FULL_STRICT.id {
            ContractOutcome::Failed
        } else {
            ContractOutcome::Passed
        };
        assert_eq!(check.outcome(), expected, "{id}");
    }

    // Resource scope must follow the complete evaluation, including inherited admins.
    let mut inputs = collected.receipt.inputs.clone();
    for member in &mut inputs.members[..2] {
        member.two_factor_enabled = Some(false);
    }
    inputs.roster.as_mut().unwrap().roster.people[1].work_email =
        Some("ben@northwind.example".into());
    let zone = &mut inputs.zones[0];
    zone.ssl.as_mut().unwrap().value = Some("full".into());
    zone.always_use_https.as_mut().unwrap().value = Some("off".into());
    zone.min_tls_version.as_mut().unwrap().value = Some("1.0".into());
    zone.waf_ruleset = None;
    let mut second = zone.clone();
    second.zone.id = "second".into();
    second.zone.name = "second.example".into();
    inputs.zones.push(second);
    verify_all_portable(&inputs);
    let checks = rules::results(WORKSPACE, &inputs);
    for check in &checks {
        let ids: Vec<_> = check
            .failing_resources()
            .iter()
            .map(|resource| resource.id.as_str())
            .collect();
        match check.collection().rule.id {
            id if id == ADMINS_2FA.id || id == ALL_MEMBERS_2FA.id => {
                assert_eq!(ids, ["member/mem-ana", "member/mem-ben"]);
            }
            id if id == LEAVERS_REMOVED.id => assert_eq!(ids, ["member/mem-ben"]),
            id if id == ACCOUNT_2FA_ENFORCED.id
                || id == SUPER_ADMIN_COUNT.id
                || id == rules::AUDIT_LOGS_ACTIVE.id =>
            {
                assert!(ids.is_empty())
            }
            _ => {
                assert_eq!(ids, ["zone/second", &format!("zone/{ZONE_PROD_ID}")]);
                // People know a zone by its domain, not by its Cloudflare ID.
                assert_eq!(check.failing_resources()[0].name, "second.example");
            }
        }
    }

    // A known failure alongside an unknown state or unsafe ID cannot be accepted alone.
    inputs.members[1].two_factor_enabled = None;
    inputs.zones[1].ssl = None;
    inputs.zones[1].always_use_https = None;
    inputs.zones[1].min_tls_version = None;
    inputs.zones[1].waf_error = Some(SourceError::PermissionDenied);
    inputs.roster.as_mut().unwrap().roster.people[1].end_date = None;
    for check in rules::results(WORKSPACE, &inputs) {
        assert!(
            check.failing_resources().is_empty(),
            "{}",
            check.collection().rule.id
        );
    }
    inputs.members[1].two_factor_enabled = Some(false);
    inputs.members[1].id = "invalid/id".into();
    assert!(
        rules::results(WORKSPACE, &inputs)
            .iter()
            .all(|check| check.failing_resources().is_empty())
    );

    // Pausing a zone is no proof that what failed on it was fixed.
    let mut in_use = collected.receipt.inputs.clone();
    let mut old = in_use.zones[0].clone();
    old.zone.id = "old".to_owned();
    old.zone.name = "old.example".to_owned();
    old.ssl.as_mut().unwrap().value = Some("off".to_owned());
    old.always_use_https.as_mut().unwrap().value = Some("off".to_owned());
    old.min_tls_version.as_mut().unwrap().value = Some("1.0".to_owned());
    old.waf_ruleset = None;
    in_use.zones.push(old);
    let mut paused = in_use.clone();
    paused.zones.last_mut().unwrap().zone.paused = true;
    let stopped = passes_once_stopped(
        &rules::results(WORKSPACE, &in_use),
        &rules::results(WORKSPACE, &paused),
    );
    assert_eq!(stopped.len(), 4, "{stopped:?}");

    // Zero token leakage in receipts or debug output.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!receipt_json.contains(TOKEN));
    let token = Token::new(TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "Token(..)");
    let client = Cloudflare::new(fake.origin.clone()).unwrap();
    assert!(!format!("{client:?}").contains(TOKEN));
}

#[tokio::test]
async fn free_plan_waf_is_out_of_licence_never_fail_and_pro_waf_enforces_rules_and_permissions() {
    // 1. Free-plan zone -> InsufficientEvidence with OutOfLicence, NEVER Failed, health Verified!
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.seed_free_zone();
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(
        waf_check.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    // Paid WAF endpoint was not even called on confirmed Free zone.
    assert_eq!(
        fake.hits(&format!(
            "/client/v4/zones/{ZONE_FREE_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        )),
        0
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Pro zone with log-only override -> Failed!
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            Some("log"),
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. Pro zone with Free Managed Ruleset only -> Failed!
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json(
            "000000000000000000000000dfb893ba",
            true,
            None,
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 4. Pro zone with HTTP 403 -> InsufficientEvidence naming Zone WAF Read + permission false.
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    let granted = rules::granted(&collected.receipt.inputs);
    assert!(granted.contains(&(ZONE_WAF_READ, Some(false))));
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ZONE_WAF_READ))
    );
    verify_all_portable(&collected.receipt.inputs);

    // 5. Enterprise-plan zone with account-level managed WAF passes when zone entrypoint is 404,
    //    and reports missing Account WAF Read on HTTP 403.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(envelope(json!({
            "id": ACCOUNT_ID,
            "name": "Northwind Ent",
            "type": "enterprise",
            "settings": { "enforce_twofactor": true }
        })))],
    );
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![zone_json(
                ZONE_PROD_ID,
                "northwind.example",
                "enterprise",
                "Enterprise Website",
                false,
            )],
            1,
            50,
            1,
            1,
        ))],
    );
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::NOT_FOUND,
            10003,
            "could not find entrypoint ruleset",
        )],
    );
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            10000,
            "Authentication error",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ACCOUNT_WAF_READ))
    );
    verify_all_portable(&collected.receipt.inputs);

    // 6. Cloudflare's other ways to refuse the token itself (a malformed or deleted one) -> the run
    //    is refused before any other read, and no permission is reported as missing.
    for (status, code, message) in [
        (StatusCode::BAD_REQUEST, 6003, "Invalid request headers"),
        (
            StatusCode::BAD_REQUEST,
            9106,
            "Authentication failed (status: 400)",
        ),
        (StatusCode::FORBIDDEN, 9109, "Invalid access token"),
        (
            StatusCode::FORBIDDEN,
            10000,
            "This bearer token type is no longer supported. Use an API token instead.",
        ),
    ] {
        fake.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}"),
            vec![Page::cf_error(status, code, message)],
        );
        let before = fake.requests().len();
        let collected = harness
            .collect(&fake, &configured_settings(), Some(&clean_roster()))
            .await;
        assert_eq!(collected.failure, Some(Failure::TokenRefused), "{message}");
        assert_eq!(collected.health.state, HealthState::Revoked, "{message}");
        assert_eq!(fake.requests().len(), before + 1, "{message}");
        assert!(
            rules::granted(&collected.receipt.inputs)
                .iter()
                .all(|(_, granted)| granted.is_none()),
            "{message}"
        );
        assert!(
            collected
                .receipt
                .outcomes
                .values()
                .all(|outcome| *outcome == Outcome::InsufficientEvidence),
            "{message}"
        );
    }
}

#[tokio::test]
async fn pagination_gap_and_rate_limit_never_pass_and_retry_after_waits_and_recovers() {
    // 1. Multi-page members: page 2 fails with 500 -> PaginationGap -> InsufficientEvidence.
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![member_json(
                MEMBER_ANA,
                "ana@northwind.example",
                "accepted",
                Some(true),
                &["Super Administrator - All Privileges"],
            )],
            1,
            50,
            2,
            2,
        ))],
    );
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=2&per_page=50"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::PaginationGap));
    for rule in [
        ADMINS_2FA,
        ALL_MEMBERS_2FA,
        SUPER_ADMIN_COUNT,
        LEAVERS_REMOVED,
    ] {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // A member deleted while the pages are read lowers the count and moves another one, never read,
    // onto the first page.
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=2&per_page=50"),
        vec![Page::ok(paged_envelope(vec![], 2, 50, 1, 1))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.outcomes[ADMINS_2FA.id],
        Outcome::InsufficientEvidence
    );

    // 2. HTTP 429 with retry-after: 0 retries and succeeds.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(envelope(json!({
                "id": ACCOUNT_ID,
                "name": "Northwind",
                "type": "standard",
                "settings": { "enforce_twofactor": true }
            }))),
        ],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[ACCOUNT_2FA_ENFORCED.id],
        Outcome::Passed
    );
    assert_eq!(fake.hits(&format!("/client/v4/accounts/{ACCOUNT_ID}")), 2);

    // 3. HTTP 429 with no Retry-After stops immediately as RateLimited.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.account_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        collected.receipt.outcomes[ACCOUNT_2FA_ENFORCED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.reason, Some(CoverageReason::RateLimit));
    verify_all_portable(&collected.receipt.inputs);
}

fn owasp_ruleset_with_rule_overrides(expression: Option<&str>, override_rules: Value) -> Value {
    let mut rule = json!({
        "id": "rule-owasp-1",
        "action": "execute",
        "enabled": true,
        "action_parameters": {
            "id": CLOUDFLARE_OWASP_RULESET_ID,
            "overrides": {
                "rules": override_rules
            }
        }
    });
    if let Some(expr) = expression {
        rule["expression"] = json!(expr);
    }
    envelope(json!({
        "id": "ep-waf-owasp",
        "phase": "http_request_firewall_managed",
        "version": "1",
        "last_updated": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "rules": [rule]
    }))
}

#[tokio::test]
async fn zone_waf_expression_requires_full_zone_scope_and_never_passes_ent_plan_on_pro_or_business()
{
    let zone_waf_path = format!(
        "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );

    // 1. Narrow subset expressions and Enterprise-only plan predicates on a Pro zone must fail.
    for (case, expr) in [
        (
            "uri path subset",
            "http.request.uri.path starts_with \"/admin\"",
        ),
        ("host subset", "http.host eq \"api.northwind.example\""),
        ("ENT plan predicate on Pro", "cf.zone.plan eq \"ENT\""),
        ("ne PRO predicate on Pro", "cf.zone.plan ne \"PRO\""),
        ("other zone name", "cf.zone.name eq \"other.example\""),
    ] {
        let fake = FakeCloudflare::start().await;
        fake.set(
            &zone_waf_path,
            vec![Page::ok(waf_ruleset_json_with_expression(
                CLOUDFLARE_MANAGED_RULESET_ID,
                true,
                None,
                expr,
            ))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
            Outcome::Failed,
            "Pro zone expression case '{case}' must fail"
        );
        if case == "uri path subset" {
            let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
                .into_iter()
                .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
                .unwrap();
            assert!(
                waf_check
                    .observations()
                    .iter()
                    .any(|obs| obs.detail.contains("subset")),
                "narrow zone expression failure should explain traffic subset scoping"
            );
        }
        verify_all_portable(&collected.receipt.inputs);
    }

    // 2. Business zone with `cf.zone.plan eq "ENT"` must also fail (never falsely pass).
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![zone_json(
                ZONE_PROD_ID,
                "northwind.example",
                "business",
                "Business Website",
                false,
            )],
            1,
            50,
            1,
            1,
        ))],
    );
    fake.set(
        &zone_waf_path,
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. Full-zone expressions (`true`, `(true)`, `cf.zone.name eq "<zone>"`, blank, or omitted)
    //    pass cleanly.
    for (case, expr) in [
        ("true", Some("true")),
        ("parenthesized true", Some("(true)")),
        (
            "matching zone name",
            Some("cf.zone.name eq \"northwind.example\""),
        ),
        ("whitespace-only expression", Some("   ")),
        ("omitted expression", None),
    ] {
        let fake = FakeCloudflare::start().await;
        fake.set(
            &zone_waf_path,
            vec![Page::ok(owasp_ruleset_with_rule_overrides(expr, json!([])))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
            Outcome::Passed,
            "full-zone expression case '{case}' must pass"
        );
        verify_all_portable(&collected.receipt.inputs);
    }
}
