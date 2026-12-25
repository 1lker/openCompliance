//! Unit tests for the Supabase collector, client, config, all 15 rules, plan gating,
//! permissions, rate limits and offline replay. No test calls live Supabase.

use std::{path::Path, time::Duration};

use super::{
    Config,
    client::{Token, rate_limit_reset, retry_after},
    observe,
    rules::{
        self, ALL, BACKUPS_READ, DATABASE_BACKUPS_ENABLED, DATABASE_PITR_ENABLED,
        INTENTIONALLY_PUBLIC_BUCKETS, JUDGES, LEAVER_GRACE_DAYS, ORGANIZATION_ADMIN_READ,
        ORGANIZATION_PROJECTS_READ, Receipt, SECURITY_ADVISOR_NO_CRITICAL_FINDINGS,
    },
    test_support::{
        BRANCH_PROJECT, FakeSupabase, ORG_SLUG, PROD_PROJECT, Page, TOKEN, hr_person,
        hr_roster_recorded, project_entry, run_settings, token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, health::HealthState, portable,
    },
    hr_roster::Status as HrStatus,
    test_settings::Value as SettingValue,
    token_account::TokenAccount,
};

const WORKSPACE: &str = "northwind";

fn verify_all_portable(results: &[CheckResult]) {
    assert_eq!(results.len(), ALL.len());
    for result in results {
        let bundle = portable::export(WORKSPACE, result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        let verified =
            portable::verify_judged(&bytes[..], &digest, ALL, &JUDGES).unwrap_or_else(|err| {
                panic!(
                    "{} failed portable replay: {err}",
                    result.collection().rule.id
                )
            });
        assert_eq!(verified.outcome, result.outcome());
        assert_eq!(verified.check_id, bundle.check_id);
    }
}

fn default_hr_roster() -> crate::hr_roster::Recorded {
    hr_roster_recorded(
        vec![
            hr_person("w1", HrStatus::Active, None, Some("ana@northwind.example")),
            hr_person("w2", HrStatus::Active, None, Some("ben@northwind.example")),
            hr_person(
                "w3",
                HrStatus::Leaver,
                Some("2025-06-01"),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    )
}

#[tokio::test]
async fn healthy_pro_org_passes_all_15_rules_replays_offline_and_leaks_no_secrets() {
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let settings = run_settings(Some(7), Some(vec![]));
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &settings,
        super::deadline(),
    )
    .await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(fake.non_get_hits(), 0);
    // Preview branch must never be queried.
    assert_eq!(
        fake.hits(&format!(
            "/v1/projects/{BRANCH_PROJECT}/network-restrictions"
        )),
        0
    );
    assert_eq!(
        fake.hits(&format!("/v1/projects/{BRANCH_PROJECT}/storage/buckets")),
        0
    );

    assert!(
        collected
            .results
            .iter()
            .find(|result| result.collection().rule.id == "supabase-org-leavers-removed")
            .unwrap()
            .observations()
            .iter()
            .any(|obs| obs.key == "who-left-3-w3")
    );
    for result in &collected.results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "{} did not pass: {:?}",
            result.collection().rule.id,
            result.observations()
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
    }

    let granted = rules::granted(&collected.receipt.inputs);
    assert!(granted.iter().all(|(_, state)| *state == Some(true)));

    // Offline replay via Receipt::replay reproduces exact CheckResults and check IDs.
    let stored_json = serde_json::to_string(&collected.receipt).unwrap();
    let roundtrip: Receipt = serde_json::from_str(&stored_json).unwrap();
    let replayed = roundtrip.replay(WORKSPACE).expect("receipt must replay");
    assert_eq!(replayed.len(), collected.results.len());
    for (orig, rep) in collected.results.iter().zip(&replayed) {
        assert_eq!(orig.outcome(), rep.outcome());
        assert_eq!(orig.collection(), rep.collection());
        assert_eq!(orig.observations(), rep.observations());
        let orig_bundle = portable::export(WORKSPACE, orig).unwrap();
        let rep_bundle = portable::export(WORKSPACE, rep).unwrap();
        assert_eq!(orig_bundle.check_id, rep_bundle.check_id);
    }

    // Portable verification across all 15 rules (judged + non-judged).
    verify_all_portable(&collected.results);

    // No token or auth config secrets anywhere in receipt or exports.
    for secret in [
        TOKEN,
        "must-never-be-read-jwt-secret",
        "must-never-be-read-smtp-pass",
    ] {
        assert!(!stored_json.contains(secret), "receipt leaked {secret}");
        for result in &collected.results {
            let exported =
                serde_json::to_string(&portable::export(WORKSPACE, result).unwrap()).unwrap();
            assert!(!exported.contains(secret), "export leaked {secret}");
        }
    }

    // Historical receipts keep their original check set and portable identities.
    let mut historical = roundtrip.clone();
    historical.checks.truncate(11);
    historical.rule_versions.insert(
        rules::AUTH_MFA_ENABLED.id.to_owned(),
        rules::AUTH_MFA_ENABLED_V1.version.to_owned(),
    );
    for rule in &ALL[11..] {
        historical.rule_versions.remove(rule.id);
    }
    assert_eq!(historical.replay(WORKSPACE).unwrap().len(), 11);

    // Disabled settings fail independently of an incomplete reading.
    for (setting, outcome) in [
        (Some(false), Outcome::Failed),
        (None, Outcome::InsufficientEvidence),
    ] {
        let mut inputs = roundtrip.inputs.clone();
        for snapshot in inputs.project_snapshots.values_mut() {
            if let Some(auth) = &mut snapshot.auth_config {
                auth.mfa_max_enrolled_factors = setting.map(|_| 0);
                auth.password_hibp_enabled = setting;
                auth.password_min_length = setting.map(|_| 7);
                auth.mailer_autoconfirm = setting.map(|_| true);
                auth.refresh_token_rotation_enabled = setting;
            }
        }
        let results = rules::evaluate_all(WORKSPACE, &inputs);
        for check in &results[10..] {
            assert_eq!(check.outcome(), outcome);
            if outcome == Outcome::Failed {
                assert_eq!(check.failing_resources()[0].id, "project/proj-prod-01");
            } else {
                assert!(check.failing_resources().is_empty());
            }
        }
        verify_all_portable(&results);
    }

    // A finding without a level is not a harmless one; the empty list above still passes.
    let mut inputs = roundtrip.inputs.clone();
    inputs
        .project_snapshots
        .get_mut(PROD_PROJECT)
        .unwrap()
        .security_advisors
        .as_mut()
        .unwrap()
        .lints
        .push(rules::AdvisorLint {
            name: "rls_disabled_in_public".into(),
            level: None,
            entity: Some("public.orders".into()),
            categories: vec!["SECURITY".into()],
            title: None,
            detail: None,
            cache_key: None,
            remediation: None,
        });
    let results = rules::evaluate_all(WORKSPACE, &inputs);
    for index in [6, 7] {
        assert_eq!(results[index].outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            results[index].collection().coverage.reasons(),
            &[CoverageReason::NotStated]
        );
    }
    verify_all_portable(&results);

    // Two accounts for one leaver and two tables in one project must remain independently selectable.
    let mut inputs = roundtrip.inputs.clone();
    for member in &mut inputs.members {
        member.mfa_enabled = Some(false);
        member.primary_email = Some("cleo@northwind.example".into());
    }
    let snapshot = inputs.project_snapshots.get_mut(PROD_PROJECT).unwrap();
    snapshot
        .network_restrictions
        .as_mut()
        .unwrap()
        .db_allowed_cidrs
        .push("0.0.0.0/0".into());
    snapshot.ssl_enforcement.as_mut().unwrap().database_enforced = Some(false);
    snapshot.backups.as_mut().unwrap().walg_enabled = Some(false);
    snapshot.storage_buckets.as_mut().unwrap()[0].public = Some(true);
    let report = snapshot.security_advisors.as_mut().unwrap();
    for entity in ["public.orders", "public.items"] {
        report.lints.push(rules::AdvisorLint {
            name: "rls_disabled_in_public".into(),
            level: Some("ERROR".into()),
            entity: Some(entity.into()),
            categories: vec![],
            title: None,
            detail: None,
            cache_key: None,
            remediation: None,
        });
    }
    let (receipt, results) = Receipt::build(WORKSPACE, inputs.clone());
    verify_all_portable(&results);
    let replay = receipt.replay(WORKSPACE).unwrap();
    for (check, rerun) in results.iter().zip(replay).take(10) {
        let rule = check.collection().rule.id;
        let expected: &[&str] = match rule {
            "supabase-org-admins-mfa" => &["member/usr-ana"],
            "supabase-org-members-mfa" | "supabase-org-leavers-removed" => {
                &["member/usr-ana", "member/usr-ben"]
            }
            "supabase-security-advisor-rls-protected"
            | "supabase-security-advisor-no-critical-findings" => &[
                "entity/proj-prod-01/public.items",
                "entity/proj-prod-01/public.orders",
            ],
            "supabase-storage-buckets-not-public" => &["bucket/proj-prod-01/private-docs"],
            _ => &["project/proj-prod-01"],
        };
        assert_eq!(
            check
                .failing_resources()
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            expected,
            "{rule}"
        );
        assert_eq!(check.failing_resources(), rerun.failing_resources());
    }

    // A failed receipt recorded before resource lists keeps its original check ID.
    let mut old = receipt;
    let original = results[1].clone().with_failing_resources(None);
    old.checks[1].check_id = portable::export(WORKSPACE, &original).unwrap().check_id;
    let restored = old.replay(WORKSPACE).unwrap();
    assert_eq!(
        portable::export(WORKSPACE, &restored[1]).unwrap().check_id,
        old.checks[1].check_id
    );

    // A single unnamed failure or unread source invalidates the entire selection.
    inputs
        .project_snapshots
        .get_mut(PROD_PROJECT)
        .unwrap()
        .security_advisors
        .as_mut()
        .unwrap()
        .lints[0]
        .entity = None;
    inputs.members[1].mfa_enabled = None;
    let incomplete = rules::evaluate_all(WORKSPACE, &inputs);
    for index in [1, 6, 7] {
        assert_eq!(incomplete[index].outcome(), Outcome::Failed);
        assert!(incomplete[index].failing_resources().is_empty());
    }

    // Unknown receipt version refuses replay.
    let mut unknown = roundtrip.clone();
    unknown.collector_version = "supabase-collector@0".to_owned();
    assert!(unknown.replay(WORKSPACE).is_none());

    // A project deleted while the pages are read lowers the count and moves another one, never
    // read, onto the first page.
    let page = |offset: usize, projects: Vec<serde_json::Value>, count: usize| {
        fake.set(
            &format!("/v1/organizations/{ORG_SLUG}/projects?offset={offset}&limit=100"),
            vec![Page::ok(serde_json::json!({
                "projects": projects,
                "pagination": { "count": count, "limit": 100, "offset": offset }
            }))],
        );
    };
    let production = project_entry(PROD_PROJECT, "Production", "ACTIVE_HEALTHY", false);
    page(0, vec![production], 2);
    page(1, vec![], 1);
    let shrunk = observe(
        &config,
        Some(default_hr_roster()),
        &settings,
        super::deadline(),
    )
    .await;
    assert_eq!(
        shrunk.receipt.inputs.projects_error,
        Some(rules::SourceError::PaginationGap)
    );
}

fn env_reader(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let entries: Vec<(String, String)> = values
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| {
        entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

#[test]
fn config_validates_env_vars_refuses_demo_and_unshared_oidc_and_hides_secrets() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let valid = [
        ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
        (
            "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
            "/run/secrets/supabase-pat",
        ),
    ];

    assert!(
        Config::from_settings(&policy, true, env_reader(&[]))
            .unwrap()
            .is_none()
    );
    let config = Config::from_settings(&policy, true, env_reader(&valid))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.target(), "northwind-org");
    assert_eq!(
        config.token_file(),
        Some(Path::new("/run/secrets/supabase-pat"))
    );

    // Debug never leaks token file path.
    let debug = format!("{config:?}");
    assert!(!debug.contains("/run/secrets"));
    assert!(debug.contains("northwind-org"));

    // Token Debug prints Token(..) and never prints raw secret.
    let token = Token::new(TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "Token(..)");
    assert!(!format!("{token:?}").contains(TOKEN));
    assert!(Token::new("   ").is_none());

    // Refuses !shared_oidc and public_demo and demo workspace and bad org slug.
    assert!(Config::from_settings(&policy, false, env_reader(&valid)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, env_reader(&valid)).is_err());
    assert!(
        Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", "/run/secrets/pat"),
            ])
        )
        .is_err()
    );
    for bad_slug in ["", "../escape", "bad/slug", "has space", &"a".repeat(129)] {
        assert!(
            Config::from_settings(
                &policy,
                true,
                env_reader(&[
                    ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", bad_slug),
                    ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", "/run/secrets/pat"),
                ])
            )
            .is_err(),
            "slug {bad_slug:?} must be refused"
        );
    }

    // Parameter validation & normalization.
    assert!(LEAVER_GRACE_DAYS.default.is_none());
    assert!(INTENTIONALLY_PUBLIC_BUCKETS.default.is_none());
    assert!(INTENTIONALLY_PUBLIC_BUCKETS.accepts(&SettingValue::Names {
        names: vec!["proj-1/avatars".into(), "public-assets".into()]
    }));
    assert!(!INTENTIONALLY_PUBLIC_BUCKETS.accepts(&SettingValue::Names {
        names: vec!["../escape".into()]
    }));
    assert!(!INTENTIONALLY_PUBLIC_BUCKETS.accepts(&SettingValue::Names {
        names: vec!["a/b/c".into()]
    }));
    assert_eq!(
        INTENTIONALLY_PUBLIC_BUCKETS.normalized(SettingValue::Names {
            names: vec![
                " Proj-1/Avatars ".into(),
                "proj-1/avatars".into(),
                "Assets".into(),
            ]
        }),
        SettingValue::Names {
            names: vec!["assets".into(), "proj-1/avatars".into()]
        }
    );

    // Retry-After and X-RateLimit-Reset parse delay-seconds, Unix epochs and HTTP dates cleanly.
    let now = chrono::Utc::now();
    assert_eq!(retry_after("15", now), Some(Duration::from_secs(15)));
    assert_eq!(retry_after("invalid", now), None);
    let future_epoch = (now.timestamp() + 30).to_string();
    let reset_wait = rate_limit_reset(&future_epoch, now).unwrap();
    assert!(reset_wait <= Duration::from_secs(30) && reset_wait >= Duration::from_secs(28));
    assert_eq!(rate_limit_reset("10", now), Some(Duration::from_secs(10)));

    // Check every constant permission is declared in PERMISSIONS and covered by rules.
    assert_eq!(rules::PERMISSIONS.len(), 9);
    assert_eq!(rules::CATALOG.len(), 15);
    assert!(rules::PERMISSIONS.contains(&ORGANIZATION_ADMIN_READ));
    assert!(!rules::PERMISSIONS.contains(&"organizations_read"));
    assert!(rules::PERMISSIONS.contains(&ORGANIZATION_PROJECTS_READ));
    assert!(rules::PERMISSIONS.contains(&BACKUPS_READ));
    assert!(
        DATABASE_BACKUPS_ENABLED
            .permissions
            .contains(&ORGANIZATION_ADMIN_READ)
    );
    assert!(
        DATABASE_PITR_ENABLED
            .permissions
            .contains(&ORGANIZATION_ADMIN_READ)
    );
    assert!(
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS
            .permissions
            .contains(&ORGANIZATION_ADMIN_READ)
    );
    assert!(
        super::routes::PERMISSION_PURPOSES
            .iter()
            .any(|(perm, _)| *perm == ORGANIZATION_ADMIN_READ)
    );
    assert!(
        super::routes::PERMISSION_PURPOSES
            .iter()
            .all(|(perm, _)| *perm != "organizations_read")
    );
}
